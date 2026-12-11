#ifndef LISTENER_H
#define LISTENER_H

#include <time.h>

/* The listening descriptor is owned exclusively by its listener thread. */
struct listener {
    const char *name;
    int port;
    int backlog;
    int fd;
    const char *last_stage;
    int last_errno;
    time_t last_report;
};

#define LISTENER_INIT(label, port_number, queue_size) \
    {label, port_number, queue_size, -1, NULL, 0, 0}

/* Blocks until a client connects, rebuilding the socket after persistent errors. */
int listener_accept(struct listener *listener);

#endif
