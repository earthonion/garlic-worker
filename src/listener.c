#include <errno.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>

#include "listener.h"
#include "log.h"

#define LISTENER_RETRY_SECONDS 1
#define LISTENER_REPORT_SECONDS 30

static void listener_error(struct listener *listener, const char *stage, int error) {
    time_t now = time(NULL);
    if (!listener->last_stage || strcmp(listener->last_stage, stage) != 0 ||
        listener->last_errno != error ||
        now == (time_t)-1 || now < listener->last_report ||
        now - listener->last_report >= LISTENER_REPORT_SECONDS) {
        garlic_log("[Garlic] %s: %s failed on port %d: errno %d (%s)\n",
                   listener->name, stage, listener->port, error, strerror(error));
        listener->last_stage = stage;
        listener->last_errno = error;
        listener->last_report = now;
    }
}

static void listener_close(struct listener *listener) {
    if (listener->fd >= 0) {
        close(listener->fd);
        listener->fd = -1;
    }
}

static int listener_open(struct listener *listener) {
    listener->fd = socket(AF_INET, SOCK_STREAM, 0);
    if (listener->fd < 0) {
        listener_error(listener, "socket", errno);
        return -1;
    }

    int opt = 1;
    if (setsockopt(listener->fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt)) < 0) {
        int error = errno;
        listener_error(listener, "setsockopt", error);
        listener_close(listener);
        return -1;
    }

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons(listener->port);
    if (bind(listener->fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        int error = errno;
        listener_error(listener, "bind", error);
        listener_close(listener);
        return -1;
    }
    if (listen(listener->fd, listener->backlog) < 0) {
        int error = errno;
        listener_error(listener, "listen", error);
        listener_close(listener);
        return -1;
    }

    if (!listener->last_stage || strcmp(listener->last_stage, "accept") != 0)
        garlic_log("[Garlic] %s listening on port %d\n", listener->name, listener->port);
    return 0;
}

int listener_accept(struct listener *listener) {
    for (;;) {
        if (listener->fd < 0 && listener_open(listener) < 0) {
            sleep(LISTENER_RETRY_SECONDS);
            continue;
        }

        int client = accept(listener->fd, NULL, NULL);
        if (client >= 0) {
            listener->last_stage = NULL;
            return client;
        }

        int error = errno;
        if (error == EINTR) continue;
        listener_error(listener, "accept", error);

        /* A refused handshake or temporary resource shortage leaves the
         * listening socket usable. All other failures rebuild it. */
        if (error != ECONNABORTED && error != EAGAIN && error != EWOULDBLOCK &&
            error != EMFILE && error != ENFILE && error != ENOMEM && error != ENOBUFS)
            listener_close(listener);
        sleep(LISTENER_RETRY_SECONDS);
    }
}
