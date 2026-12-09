#include <stdio.h>
#include <stdarg.h>
#include <fcntl.h>
#include <unistd.h>
#include <string.h>
#include <stdint.h>
#include <pthread.h>
#include <errno.h>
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

static int g_log_fd = -1;
/* garlic_log() runs before log_init() during savedata_init(). */
static int g_clients[LOG_MAX_CLIENTS] = {-1, -1, -1, -1, -1, -1, -1, -1};
static char g_last_message[4096];
static unsigned g_repeat_count = 0;
static pthread_mutex_t g_log_mutex = PTHREAD_MUTEX_INITIALIZER;

static void log_write(const char *buf, int n) {
    printf("%s", buf);
    if (g_log_fd >= 0 && n > 0)
        write(g_log_fd, buf, n);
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
    for (int i = 0; i < LOG_MAX_CLIENTS; i++) g_clients[i] = -1;
    g_log_fd = open(LOG_PATH, O_CREAT | O_WRONLY | O_APPEND, 0644);
    if (g_log_fd < 0)
        printf("[Garlic] Warning: could not open log file %s\n", LOG_PATH);
}

void log_flush(void) {
    pthread_mutex_lock(&g_log_mutex);
    log_write_repeat_summary();
    g_repeat_count = 0;
    if (g_log_fd >= 0) fsync(g_log_fd);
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
