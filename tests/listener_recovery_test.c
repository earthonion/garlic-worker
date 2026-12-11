#include <assert.h>
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <sys/socket.h>

#include "listener.h"

static int failure_mode;
static int failures_left;
static int next_fd;
static int sockets;
static int closes;
static int accepts;
static int sleeps;
static int errors;
static int started;
static char last_error[256];

enum { FAIL_SOCKET, FAIL_BIND, FAIL_LISTEN, FAIL_ACCEPT_BADFD,
       FAIL_ACCEPT_INTERRUPT, FAIL_ACCEPT_RESOURCES, FAIL_ACCEPT_163 };

int mock_socket(int domain, int type, int protocol) {
    (void)domain; (void)type; (void)protocol;
    sockets++;
    if (failure_mode == FAIL_SOCKET && failures_left-- > 0) {
        errno = ENETDOWN;
        return -1;
    }
    return next_fd++;
}

int mock_setsockopt(int fd, int level, int name, const void *value, socklen_t length) {
    (void)fd; (void)level; (void)name; (void)value; (void)length;
    return 0;
}

int mock_bind(int fd, const struct sockaddr *address, socklen_t length) {
    (void)fd; (void)address; (void)length;
    if (failure_mode == FAIL_BIND && failures_left-- > 0) {
        errno = EADDRNOTAVAIL;
        return -1;
    }
    return 0;
}

int mock_listen(int fd, int backlog) {
    (void)fd; (void)backlog;
    if (failure_mode == FAIL_LISTEN && failures_left-- > 0) {
        errno = ENETDOWN;
        return -1;
    }
    return 0;
}

int mock_accept(int fd, struct sockaddr *address, socklen_t *length) {
    (void)fd; (void)address; (void)length;
    accepts++;
    if (failures_left-- > 0) {
        if (failure_mode == FAIL_ACCEPT_BADFD) errno = EBADF;
        else if (failure_mode == FAIL_ACCEPT_INTERRUPT) errno = EINTR;
        else if (failure_mode == FAIL_ACCEPT_RESOURCES) errno = EMFILE;
        else errno = 163; /* Observed on PS5 13.60; meaning unverified. */
        return -1;
    }
    return 200;
}

int mock_close(int fd) {
    assert(fd >= 100 && fd != 42); /* Listener must never close a worker fd. */
    closes++;
    return 0;
}

unsigned mock_sleep(unsigned seconds) {
    assert(seconds >= 1);
    sleeps++;
    return 0;
}

time_t mock_time(time_t *out) {
    if (out) *out = 100;
    return 100;
}

void garlic_log(const char *format, ...) {
    char line[256];
    va_list args;
    va_start(args, format);
    vsnprintf(line, sizeof(line), format, args);
    va_end(args);
    if (strstr(line, "failed")) {
        errors++;
        strcpy(last_error, line);
    } else if (strstr(line, "listening")) {
        started++;
    }
}

static void run_case(int mode, const char *stage, int expected_sockets,
                     int expected_closes, int expected_sleeps, int expected_errors) {
    failure_mode = mode;
    failures_left = 3;
    next_fd = 100;
    sockets = closes = accepts = sleeps = errors = started = 0;
    last_error[0] = 0;
    struct listener listener = LISTENER_INIT("Test listener", 9089, 2);

    assert(listener_accept(&listener) == 200);
    assert(sockets == expected_sockets);
    assert(closes == expected_closes);
    assert(sleeps == expected_sleeps);
    if (errors != expected_errors)
        fprintf(stderr, "mode %d: errors %d, expected %d, last: %s\n",
                mode, errors, expected_errors, last_error);
    assert(errors == expected_errors); /* Repeated failures are rate limited. */
    if (expected_errors) {
        assert(strstr(last_error, stage));
        assert(strstr(last_error, "9089"));
        if (mode == FAIL_ACCEPT_163)
            assert(strstr(last_error, "errno 163"));
    }
    assert(started == 1);
    mock_close(listener.fd);
}

int main(void) {
    run_case(FAIL_SOCKET, "socket", 4, 0, 3, 1);
    run_case(FAIL_BIND, "bind", 4, 3, 3, 1);
    run_case(FAIL_LISTEN, "listen", 4, 3, 3, 1);
    run_case(FAIL_ACCEPT_BADFD, "accept", 4, 3, 3, 1);
    run_case(FAIL_ACCEPT_INTERRUPT, "accept", 1, 0, 0, 0);
    run_case(FAIL_ACCEPT_RESOURCES, "accept", 1, 0, 3, 1);
    run_case(FAIL_ACCEPT_163, "accept", 4, 3, 3, 1);
    puts("listener recovery checks passed");
    return 0;
}
