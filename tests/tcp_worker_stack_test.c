#include <assert.h>
#include <pthread.h>
#include <stddef.h>
#include "../src/ps5/tcp_worker_stack.h"

int main(void) {
    pthread_attr_t attr;
    size_t size = 0;
    assert(garlic_tcp_worker_attr(&attr) == 0);
    assert(pthread_attr_getstacksize(&attr, &size) == 0);
    assert(size == GARLIC_TCP_WORKER_STACK_BYTES);
    assert(pthread_attr_destroy(&attr) == 0);
    return 0;
}
