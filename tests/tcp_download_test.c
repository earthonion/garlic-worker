#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "tcp.h"

int http_tcp_connect(const char *host, int port) {
    (void)host; (void)port;
    return -1;
}
void garlic_log(const char *fmt, ...) { (void)fmt; }

typedef struct { int fd; const char *header; const char *payload; } server_args_t;

static void send_piece(int fd, const void *data, size_t len) {
    const char *p = data;
    for (size_t i = 0; i < len; ++i)
        assert(send(fd, p + i, 1, 0) == 1);
}

static void *server_thread(void *opaque) {
    server_args_t *args = opaque;
    uint32_t length;
    char request[256];
    assert(recv(args->fd, &length, 4, MSG_WAITALL) == 4);
    length = ntohl(length);
    assert(length < sizeof(request));
    assert(recv(args->fd, request, length, MSG_WAITALL) == (ssize_t)length);
    request[length] = 0;
    assert(strstr(request, "\"type\":\"file_request\"") != NULL);
    uint32_t header_length = htonl((uint32_t)strlen(args->header));
    send_piece(args->fd, &header_length, 4);
    send_piece(args->fd, args->header, strlen(args->header));
    if (args->payload) send_piece(args->fd, args->payload, strlen(args->payload));
    close(args->fd);
    return NULL;
}

static void run_case(const char *header, const char *payload, int success) {
    int pair[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
    server_args_t args = {pair[1], header, payload};
    pthread_t thread;
    assert(pthread_create(&thread, NULL, server_thread, &args) == 0);
    tcp_conn_t conn = {pair[0], 1};
    const char *path = "tests/.tcp-download-fixture";
    int result = tcp_request_file(&conn, "test-job", path);
    if (success) {
        char actual[32] = {0};
        FILE *f = fopen(path, "rb");
        assert(result == 0 && conn.connected && f);
        assert(fread(actual, 1, strlen(payload), f) == strlen(payload));
        assert(strcmp(actual, payload) == 0);
        fclose(f);
        unlink(path);
        tcp_disconnect(&conn);
    } else {
        assert(result == -1 && !conn.connected && conn.sock == -1);
        assert(access(path, F_OK) != 0);
        char unused[8];
        assert(tcp_recv_msg(&conn, unused, sizeof(unused)) == -1);
    }
    assert(pthread_join(thread, NULL) == 0);
}

int main(void) {
    run_case("{\"type\":\"file_data\",\"size\":7}", "payload", 1);
    run_case("{\"size\":7,\"type\":\"file_data\"}", "payload", 1);
    run_case("{\"type\":\"file_data\",\"size\":10}", "abc", 0);
    run_case("{\"type\":\"file_data\",\"size\":0}", NULL, 0);
    run_case("{\"type\":\"file_data\",\"size\":-1}", NULL, 0);
    run_case("{\"type\":\"file_data\",\"size\":\"7\"}", NULL, 0);
    run_case("{\"type\":\"file_data\",\"size\":18446744073709551616}", NULL, 0);
    run_case("{\"type\":\"job\",\"size\":7}", NULL, 0);
    run_case("{\"type\":\"file_data\"}", NULL, 0);
    int full = open("/dev/full", O_WRONLY);
    if (full >= 0) {
        int pair[2];
        assert(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
        tcp_conn_t conn = {pair[0], 1};
        assert(send(pair[1], "data", 4, 0) == 4);
        assert(tcp_recv_to_file(&conn, full, 4) == -1);
        assert(!conn.connected && conn.sock == -1);
        close(pair[1]);
        close(full);
    }
    puts("TCP file download tests passed");
    return 0;
}
