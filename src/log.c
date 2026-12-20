#include <stdio.h>
#include <stdarg.h>
#include <fcntl.h>
#include <unistd.h>
#include <string.h>
#include <stdint.h>
#include <stdlib.h>
#include <limits.h>
#include <pthread.h>
#include <errno.h>
#include <dirent.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <netinet/in.h>

#include "log.h"

#ifndef LOG_PATH
#define LOG_PATH "/data/garlic/log.txt"
#endif
#ifndef LOG_STREAM_PORT
#define LOG_STREAM_PORT 9089
#endif
#define LOG_MAX_CLIENTS 8
#define LOG_ROTATE_SIZE 1048576
#define LOG_PATH_SIZE 1024

static int g_log_fd = -1;
static off_t g_log_size = 0;
static int g_rotation_warning_reported = 0;
/* garlic_log() runs before log_init() during savedata_init(). */
static int g_clients[LOG_MAX_CLIENTS] = {-1, -1, -1, -1, -1, -1, -1, -1};
static char g_last_message[4096];
static unsigned g_repeat_count = 0;
static pthread_mutex_t g_log_mutex = PTHREAD_MUTEX_INITIALIZER;

/* All file and client state below is protected by g_log_mutex. Warnings use
 * stdout directly: calling garlic_log() here would deadlock. */
static void log_warning(const char *operation, int error) {
    printf("[Garlic] Warning: log %s failed (errno %d)\n", operation, error);
}

static int log_open_active(void) {
    int fd = open(LOG_PATH, O_CREAT | O_WRONLY | O_APPEND, 0644);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) < 0) {
        int error = errno;
        close(fd);
        errno = error;
        return -1;
    }
    if (g_log_fd >= 0) close(g_log_fd);
    g_log_fd = fd;
    g_log_size = st.st_size;
    return 0;
}

static int log_archive_dir(char *dir, size_t capacity) {
    const char *slash = strrchr(LOG_PATH, '/');
    size_t parent_len = slash ? (size_t)(slash - LOG_PATH) : 0;
    int n = parent_len ? snprintf(dir, capacity, "%.*s/logs", (int)parent_len, LOG_PATH)
                       : snprintf(dir, capacity, "logs");
    if (n < 0 || (size_t)n >= capacity) {
        errno = ENAMETOOLONG;
        return -1;
    }
    if (mkdir(dir, 0755) < 0 && errno != EEXIST) return -1;
    struct stat st;
    if (stat(dir, &st) < 0 || !S_ISDIR(st.st_mode)) {
        if (errno == 0) errno = ENOTDIR;
        return -1;
    }
    return 0;
}

static int log_next_archive(const char *dir, unsigned long long *next) {
    DIR *entries = opendir(dir);
    if (!entries) return -1;
    unsigned long long highest = 0;
    struct dirent *entry;
    errno = 0;
    while ((entry = readdir(entries)) != NULL) {
        const char *name = entry->d_name;
        if (strncmp(name, "log-", 4) != 0) continue;
        const char *digits = name + 4;
        if (*digits < '0' || *digits > '9') continue;
        errno = 0;
        char *end;
        unsigned long long number = strtoull(digits, &end, 10);
        if (errno == 0 && number > highest && strcmp(end, ".txt") == 0)
            highest = number;
        errno = 0;
    }
    int error = errno;
    if (closedir(entries) < 0) return -1;
    if (error != 0) { errno = error; return -1; }
    if (highest == ULLONG_MAX) {
        errno = EOVERFLOW;
        return -1;
    }
    *next = highest + 1;
    return 0;
}

/* Report a rotation failure through every live output without calling
 * garlic_log() or attempting another rotation while the mutex is held. */
static void log_rotation_warning(const char *operation, int error) {
    if (g_rotation_warning_reported) return;
    g_rotation_warning_reported = 1;
    char message[160];
    int length = snprintf(message, sizeof(message),
                          "[Garlic] Warning: log rotation %s failed (errno %d)\n",
                          operation, error);
    if (length <= 0 || length >= (int)sizeof(message)) return;
    fwrite(message, 1, (size_t)length, stdout);
    if (g_log_fd >= 0) {
        size_t done = 0;
        while (done < (size_t)length) {
            ssize_t count = write(g_log_fd, message + done, (size_t)length - done);
            if (count < 0 && errno == EINTR) continue;
            if (count <= 0) break;
            done += (size_t)count;
            g_log_size += count;
        }
    }
    for (int i = 0; i < LOG_MAX_CLIENTS; ++i) {
        if (g_clients[i] < 0) continue;
        if (send(g_clients[i], message, length, MSG_DONTWAIT) < 0) {
            close(g_clients[i]);
            g_clients[i] = -1;
        }
    }
}

static int log_copy_range(int source, int destination, off_t start, off_t length) {
    if (lseek(source, start, SEEK_SET) < 0) return -1;
    char buffer[16384];
    while (length > 0) {
        size_t amount = length < (off_t)sizeof(buffer) ? (size_t)length : sizeof(buffer);
        ssize_t count = read(source, buffer, amount);
        if (count < 0 && errno == EINTR) continue;
        if (count < 0) return -1;
        if (count == 0) { errno = EIO; return -1; }
        size_t done = 0;
        while (done < (size_t)count) {
            ssize_t written = write(destination, buffer + done,
                                    (size_t)count - done);
            if (written < 0 && errno == EINTR) continue;
            if (written <= 0) {
                if (written == 0) errno = EIO;
                return -1;
            }
            done += (size_t)written;
        }
        length -= count;
    }
    return 0;
}

/* Prefer a newline when an older active file is already over the limit.
 * An individual line longer than the limit must be split at the limit. */
static off_t log_archive_prefix(int source, off_t size) {
    if (size <= LOG_ROTATE_SIZE) return size;
    if (lseek(source, 0, SEEK_SET) < 0) return -1;
    char buffer[16384];
    off_t position = 0, last_newline = 0;
    while (position < LOG_ROTATE_SIZE) {
        size_t amount = LOG_ROTATE_SIZE - position < (off_t)sizeof(buffer)
                      ? (size_t)(LOG_ROTATE_SIZE - position) : sizeof(buffer);
        ssize_t count = read(source, buffer, amount);
        if (count < 0 && errno == EINTR) continue;
        if (count < 0) return -1;
        if (count == 0) { errno = EIO; return -1; }
        for (ssize_t i = 0; i < count; ++i)
            if (buffer[i] == '\n') last_newline = position + i + 1;
        position += count;
    }
    return last_newline ? last_newline : LOG_ROTATE_SIZE;
}

static int log_rotate(void) {
    if (g_log_fd < 0 || g_log_size == 0) return 0;
    char dir[LOG_PATH_SIZE], archive[LOG_PATH_SIZE];
    if (log_archive_dir(dir, sizeof(dir)) < 0) {
        log_rotation_warning("archive directory", errno);
        return -1;
    }
    unsigned long long number;
    if (log_next_archive(dir, &number) < 0) {
        log_rotation_warning("archive listing", errno);
        return -1;
    }
    int source = open(LOG_PATH, O_RDONLY);
    if (source < 0) { log_rotation_warning("archive source", errno); return -1; }
    struct stat source_stat;
    if (fstat(source, &source_stat) < 0) {
        int error = errno; close(source);
        log_rotation_warning("archive stat", error); return -1;
    }
    off_t prefix = log_archive_prefix(source, source_stat.st_size);
    if (prefix <= 0) {
        int error = prefix < 0 ? errno : EIO; close(source);
        log_rotation_warning("archive boundary", error); return -1;
    }
    int archive_fd;
    for (;;) {
        int n = snprintf(archive, sizeof(archive), "%s/log-%llu.txt", dir, number);
        if (n < 0 || (size_t)n >= sizeof(archive)) {
            close(source);
            log_rotation_warning("archive path", ENAMETOOLONG);
            return -1;
        }
        /* Exclusive creation preserves existing archives, including races. */
        archive_fd = open(archive, O_WRONLY | O_CREAT | O_EXCL, 0644);
        if (archive_fd >= 0) break;
        if (errno != EEXIST || number == ULLONG_MAX) {
            int error = errno; close(source);
            log_rotation_warning("archive creation", error);
            return -1;
        }
        number++;
    }
    if (log_copy_range(source, archive_fd, 0, prefix) < 0) {
        int error = errno;
        close(source);
        close(archive_fd);
        if (unlink(archive) < 0) log_warning("archive rollback", errno);
        log_rotation_warning("archive copy", error);
        return -1;
    }
    int sync_result = fsync(archive_fd);
    int sync_error = errno;
    int close_result = close(archive_fd);
    if (sync_result < 0 || close_result < 0) {
        int error = sync_result < 0 ? sync_error : errno;
        close(source);
        if (unlink(archive) < 0) log_warning("archive rollback", errno);
        log_rotation_warning("archive sync", error);
        return -1;
    }
    /* Prepare the new active inode before replacing the old path. A failed
     * rename leaves the old active file in place and rolls back the copy. */
    char temporary[LOG_PATH_SIZE];
    int n = snprintf(temporary, sizeof(temporary), "%s.rotation-tmp", LOG_PATH);
    if (n < 0 || (size_t)n >= sizeof(temporary)) {
        close(source);
        if (unlink(archive) < 0) log_warning("archive rollback", errno);
        log_rotation_warning("temporary path", ENAMETOOLONG);
        return -1;
    }
    int new_fd = open(temporary, O_WRONLY | O_CREAT | O_EXCL | O_APPEND, 0644);
    if (new_fd < 0) {
        int error = errno;
        close(source);
        if (unlink(archive) < 0) log_warning("archive rollback", errno);
        log_rotation_warning("active preparation", error);
        return -1;
    }
    off_t tail = source_stat.st_size - prefix;
    if (log_copy_range(source, new_fd, prefix, tail) < 0 || fsync(new_fd) < 0) {
        int error = errno;
        close(source); close(new_fd);
        if (unlink(temporary) < 0) log_warning("temporary rollback", errno);
        if (unlink(archive) < 0) log_warning("archive rollback", errno);
        log_rotation_warning("active preparation", error);
        return -1;
    }
    if (close(source) < 0) {
        int error = errno; close(new_fd);
        if (unlink(temporary) < 0) log_warning("temporary rollback", errno);
        if (unlink(archive) < 0) log_warning("archive rollback", errno);
        log_rotation_warning("archive source close", error);
        return -1;
    }
    if (rename(temporary, LOG_PATH) < 0) {
        int error = errno;
        close(new_fd);
        if (unlink(temporary) < 0) log_warning("temporary rollback", errno);
        if (unlink(archive) < 0) log_warning("archive rollback", errno);
        log_rotation_warning("active replacement", error);
        return -1;
    }
    close(g_log_fd);
    g_log_fd = new_fd;
    g_log_size = tail;
    g_rotation_warning_reported = 0;
    return 0;
}

static size_t log_append_bytes(const char *buf, size_t n) {
    size_t written = 0;
    while (written < n) {
        ssize_t count = write(g_log_fd, buf + written, n - written);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) {
            log_warning("write", count == 0 ? EIO : errno);
            break;
        }
        written += (size_t)count;
        g_log_size += count;
    }
    return written;
}

static void log_rotate_full_active(void) {
    while (g_log_fd >= 0 && g_log_size >= LOG_ROTATE_SIZE)
        if (log_rotate() < 0) break;
}

static void log_write_file(const char *buf, size_t n) {
    if (g_log_fd < 0) {
        if (log_open_active() < 0) {
            log_warning("active open", errno);
            return;
        }
        log_rotate_full_active(); /* An oversized active file may predate this process. */
    }
    if (g_log_fd < 0) return;
    size_t written = 0;
    while (written < n) {
        size_t remaining = n - written;
        if (g_log_size >= LOG_ROTATE_SIZE ||
            (g_log_size > 0 && remaining > (size_t)(LOG_ROTATE_SIZE - g_log_size))) {
            if (log_rotate() < 0) {
                log_append_bytes(buf + written, remaining);
                return;
            }
            continue;
        }
        size_t chunk = remaining;
        if (chunk > LOG_ROTATE_SIZE) {
            chunk = LOG_ROTATE_SIZE;
            /* Keep complete lines when a caller supplies a huge entry. */
            for (size_t i = chunk; i > 0; --i)
                if (buf[written + i - 1] == '\n') { chunk = i; break; }
        }
        size_t count = log_append_bytes(buf + written, chunk);
        written += count;
        if (count < chunk) return;
        if (g_log_size >= LOG_ROTATE_SIZE && log_rotate() < 0) {
            log_append_bytes(buf + written, n - written);
            return;
        }
    }
}

static void log_write(const char *buf, int n) {
    if (n <= 0) return;
    fwrite(buf, 1, (size_t)n, stdout);
    log_write_file(buf, (size_t)n);
    for (int i = 0; i < LOG_MAX_CLIENTS; i++) {
        if (g_clients[i] < 0) continue;
        if (send(g_clients[i], buf, n, MSG_DONTWAIT) < 0) {
            close(g_clients[i]);
            g_clients[i] = -1;
        }
    }
}

static void log_write_repeat_summary(void) {
    if (g_repeat_count > 1) {
        char summary[64];
        int n = snprintf(summary, sizeof(summary), "[x%u]\n", g_repeat_count);
        if (n > 0) log_write(summary, n);
    }
}

void log_init(void) {
    pthread_mutex_lock(&g_log_mutex);
    for (int i = 0; i < LOG_MAX_CLIENTS; i++) g_clients[i] = -1;
    if (log_open_active() < 0)
        log_warning("active open", errno);
    else
        log_rotate_full_active();
    pthread_mutex_unlock(&g_log_mutex);
}

void log_flush(void) {
    pthread_mutex_lock(&g_log_mutex);
    log_write_repeat_summary();
    g_repeat_count = 0;
    if (g_log_fd >= 0 && fsync(g_log_fd) < 0)
        log_warning("flush", errno);
    pthread_mutex_unlock(&g_log_mutex);
}

void garlic_log(const char *fmt, ...) {
    char buf[4096];
    va_list a;
    va_start(a, fmt);
    int n = vsnprintf(buf, sizeof(buf), fmt, a);
    va_end(a);
    if (n <= 0) return;
    if (n >= (int)sizeof(buf)) n = sizeof(buf) - 1;

    pthread_mutex_lock(&g_log_mutex);
    if (g_last_message[0] && strcmp(buf, g_last_message) == 0) {
        g_repeat_count++;
    } else {
        log_write_repeat_summary();
        log_write(buf, n);
        snprintf(g_last_message, sizeof(g_last_message), "%s", buf);
        g_repeat_count = 1;
    }
    pthread_mutex_unlock(&g_log_mutex);
}

static void *log_stream_thread(void *arg) {
    int port = (int)(intptr_t)arg;
    int srv = socket(AF_INET, SOCK_STREAM, 0);
    if (srv < 0) return NULL;
    int opt = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons(port);
    if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(srv);
        return NULL;
    }
    listen(srv, 2);
    garlic_log("[Garlic] Log stream listening on port %d\n", port);

    while (1) {
        int cli = accept(srv, NULL, NULL);
        if (cli < 0) continue;
        pthread_mutex_lock(&g_log_mutex);
        int slot = -1;
        for (int i = 0; i < LOG_MAX_CLIENTS; i++) {
            if (g_clients[i] < 0) {
                slot = i;
                break;
            }
        }
        if (slot >= 0) {
            g_clients[slot] = cli;
            const char banner[] = "Garlic log stream\n";
            log_write(banner, sizeof(banner) - 1);
        } else {
            close(cli);
        }
        pthread_mutex_unlock(&g_log_mutex);
    }
    return NULL;
}

void log_stream_start(int port) {
    pthread_t tid;
    int error = pthread_create(&tid, NULL, log_stream_thread, (void *)(intptr_t)port);
    if (error != 0) {
        garlic_log("[Garlic] Warning: could not start log stream (error %d)\n", error);
        return;
    }
    pthread_detach(tid);
}
