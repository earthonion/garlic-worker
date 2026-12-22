#ifndef GARLIC_TCP_WORKER_STACK_H
#define GARLIC_TCP_WORKER_STACK_H

#include <pthread.h>
#include <stddef.h>

#define GARLIC_TCP_WORKER_STACK_BYTES (4u * 1024u * 1024u)

static inline int garlic_tcp_worker_attr(pthread_attr_t *attr) {
    int rc = pthread_attr_init(attr);
    if (rc != 0) return rc;
    rc = pthread_attr_setstacksize(attr, GARLIC_TCP_WORKER_STACK_BYTES);
    if (rc != 0) pthread_attr_destroy(attr);
    return rc;
}

#endif
