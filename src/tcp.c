#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <ctype.h>
#include <limits.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include "tcp.h"
#include "util.h"
#include "log.h"
#include "http.h"  /* for http_tcp_connect */

/* ── Send/recv helpers ─────────────────────────────────────────── */

static int tcp_send_all(int sock, const void *buf, int len) {
    const char *p = buf;
    int remaining = len;
    while (remaining > 0) {
        ssize_t n = send(sock, p, remaining, 0);
        if (n <= 0) return -1;
        p += n;
        remaining -= n;
    }
    return 0;
}

static int tcp_recv_exact(int sock, void *buf, int n) {
    char *p = buf;
    int remaining = n;
    while (remaining > 0) {
        ssize_t r = recv(sock, p, remaining, 0);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) return -1;
        p += r;
        remaining -= r;
    }
    return 0;
}

/* ── Public API ────────────────────────────────────────────────── */

int tcp_connect_server(tcp_conn_t *conn, const char *host, int port) {
    conn->sock = http_tcp_connect(host, port);
    if (conn->sock < 0) {
        conn->connected = 0;
        return -1;
    }

    /* Longer timeouts for persistent connection (2 minutes) */
    struct timeval tv = {120, 0};
    setsockopt(conn->sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(conn->sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    conn->connected = 1;
    return 0;
}

void tcp_disconnect(tcp_conn_t *conn) {
    if (conn->sock >= 0) {
        close(conn->sock);
        conn->sock = -1;
    }
    conn->connected = 0;
}

int tcp_send_msg(tcp_conn_t *conn, const char *json_str) {
    if (!conn->connected) return -1;
    uint32_t len = strlen(json_str);
    uint32_t net_len = htonl(len);
    if (tcp_send_all(conn->sock, &net_len, 4) < 0) return -1;
    if (tcp_send_all(conn->sock, json_str, len) < 0) return -1;
    return 0;
}

int tcp_recv_msg(tcp_conn_t *conn, char *buf, int buf_size) {
    if (!conn->connected) return -1;

    uint32_t net_len;
    if (tcp_recv_exact(conn->sock, &net_len, 4) < 0) return -1;
    uint32_t len = ntohl(net_len);

    if (buf_size <= 0 || len >= (uint32_t)buf_size) {
        garlic_log("[TCP] Message too large: %u bytes\n", len);
        return -1;
    }

    if (tcp_recv_exact(conn->sock, buf, len) < 0) return -1;
    buf[len] = '\0';
    return (int)len;
}

int tcp_recv_to_file(tcp_conn_t *conn, int fd, int64_t size) {
    char buf[BUF_SIZE];
    int64_t received = 0;
    if (!conn->connected || size <= 0) {
        tcp_disconnect(conn);
        return -1;
    }
    while (received < size) {
        size_t wanted = size - received < (int64_t)sizeof(buf)
            ? (size_t)(size - received) : sizeof(buf);
        ssize_t n = recv(conn->sock, buf, wanted, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            int saved_errno = n < 0 ? errno : 0;
            garlic_log("[TCP] File receive failed: received=%lld expected=%lld errno=%d\n",
                       (long long)received, (long long)size, saved_errno);
            tcp_disconnect(conn);
            return -1;
        }
        size_t written = 0;
        while (written < (size_t)n) {
            ssize_t w = write(fd, buf + written, (size_t)n - written);
            if (w < 0 && errno == EINTR) continue;
            if (w <= 0) {
                int saved_errno = w < 0 ? errno : 0;
                garlic_log("[TCP] File write failed: received=%lld expected=%lld errno=%d\n",
                           (long long)(received + n), (long long)size, saved_errno);
                tcp_disconnect(conn);
                return -1;
            }
            written += (size_t)w;
        }
        received += n;
    }
    return 0;
}

static void skip_space(const char **p) {
    while (isspace((unsigned char)**p)) ++*p;
}

/* The server sends {"type":"file_data","size":N}. Validate the entire
 * header before interpreting the following bytes as a ZIP stream. */
static int parse_file_header(const char *json, int64_t *size) {
    const char *p = json;
    int seen_type = 0, seen_size = 0;
    skip_space(&p);
    if (*p++ != '{') return -1;
    for (;;) {
        const char *key;
        size_t key_len;
        skip_space(&p);
        if (*p != '"') return -1;
        key = ++p;
        while (*p && *p != '"') {
            if ((unsigned char)*p < 0x20 || *p == '\\') return -1;
            ++p;
        }
        if (*p != '"') return -1;
        key_len = (size_t)(p++ - key);
        skip_space(&p);
        if (*p++ != ':') return -1;
        skip_space(&p);
        if (key_len == 4 && memcmp(key, "type", 4) == 0) {
            if (seen_type++ || strncmp(p, "\"file_data\"", 11) != 0) return -1;
            p += 11;
        } else if (key_len == 4 && memcmp(key, "size", 4) == 0) {
            if (seen_size++ || !isdigit((unsigned char)*p)) return -1;
            errno = 0;
            char *end;
            unsigned long long value = strtoull(p, &end, 10);
            if (errno == ERANGE || value == 0 || value > INT64_MAX) return -1;
            *size = (int64_t)value;
            p = end;
        } else return -1;
        skip_space(&p);
        if (*p == '}') { ++p; break; }
        if (*p++ != ',') return -1;
        skip_space(&p);
        if (*p == '}') return -1;
    }
    skip_space(&p);
    return *p == 0 && seen_type && seen_size ? 0 : -1;
}

int tcp_request_file(tcp_conn_t *conn, const char *job_id, const char *path) {
    char request[256], header[4096];
    int64_t size = 0;
    int fd = -1;
    if (snprintf(request, sizeof(request),
                 "{\"type\":\"file_request\",\"job_id\":\"%s\"}",
                 job_id) >= (int)sizeof(request) ||
        tcp_send_msg(conn, request) < 0) {
        garlic_log("[TCP] Failed to send file_request\n");
        goto failed;
    }
    if (tcp_recv_msg(conn, header, sizeof(header)) < 0) {
        garlic_log("[TCP] Failed to receive file_data header\n");
        goto failed;
    }
    if (parse_file_header(header, &size) < 0) {
        garlic_log("[TCP] Invalid file_data header\n");
        goto failed;
    }
    fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (fd < 0) {
        garlic_log("[TCP] Failed to create download file: errno=%d\n", errno);
        goto failed;
    }
    if (tcp_recv_to_file(conn, fd, size) < 0) goto failed;
    if (close(fd) < 0) {
        fd = -1;
        garlic_log("[TCP] Failed to close download file: errno=%d\n", errno);
        goto failed;
    }
    garlic_log("[TCP] Downloaded %lld bytes\n", (long long)size);
    return 0;
failed:
    if (fd >= 0) close(fd);
    unlink(path);
    tcp_disconnect(conn);
    return -1;
}

int tcp_send_file(tcp_conn_t *conn, const char *path) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;

    char buf[BUF_SIZE];
    ssize_t n;
    while ((n = read(fd, buf, sizeof(buf))) > 0) {
        if (tcp_send_all(conn->sock, buf, n) < 0) {
            close(fd);
            return -1;
        }
    }
    close(fd);
    return (n < 0) ? -1 : 0;
}
