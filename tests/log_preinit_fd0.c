#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "log.h"

int main(int argc, char **argv) {
    if (argc != 2 || (strcmp(argv[1], "writable") && strcmp(argv[1], "shutdown")))
        return 2;

    int pair[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair) < 0) return 2;
    if (pair[0] != STDIN_FILENO) {
        if (dup2(pair[0], STDIN_FILENO) < 0) return 2;
        close(pair[0]);
    }
    signal(SIGPIPE, SIG_IGN);
    if (!strcmp(argv[1], "shutdown") && shutdown(STDIN_FILENO, SHUT_WR) < 0)
        return 2;

    /* The production bug sent to fd 0 (or closed it after a failed send). */
    garlic_log("early log before log_init\n");
    if (fcntl(STDIN_FILENO, F_GETFD) < 0) {
        fprintf(stderr, "logging closed fd 0\n");
        return 1;
    }
    if (!strcmp(argv[1], "writable")) {
        char buf[64];
        ssize_t n = recv(pair[1], buf, sizeof(buf), MSG_DONTWAIT);
        if (n != -1 || (errno != EAGAIN && errno != EWOULDBLOCK)) {
            fprintf(stderr, "logging wrote to unregistered fd 0\n");
            return 1;
        }
    }
    close(pair[1]);
    close(STDIN_FILENO);
    return 0;
}
