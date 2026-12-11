#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <pthread.h>
#include <stdint.h>

#include "killswitch.h"
#include "log.h"
#include "listener.h"

static void *killswitch_thread(void *arg) {
    int port = (int)(intptr_t)arg;
    struct listener listener = LISTENER_INIT("Kill switch", port, 1);

    while (1) {
        int cli = listener_accept(&listener);

        char buf[16] = {0};
        ssize_t n = read(cli, buf, sizeof(buf) - 1);
        close(cli);

        if (n <= 0) continue;

        /* Strip trailing whitespace */
        while (n > 0 && (buf[n-1] == '\n' || buf[n-1] == '\r' || buf[n-1] == ' '))
            buf[--n] = '\0';

        if (strcmp(buf, "kill") == 0) {
            garlic_log("[Garlic] Kill switch activated!\n");
            kill(getpid(), SIGKILL);
        }
    }

    return NULL;
}

void killswitch_start(int port) {
    pthread_t tid;
    pthread_attr_t attr;
    int error = pthread_attr_init(&attr);
    if (error == 0) {
        error = pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
        if (error == 0)
            error = pthread_create(&tid, &attr, killswitch_thread, (void *)(intptr_t)port);
        pthread_attr_destroy(&attr);
    }
    if (error != 0)
        garlic_log("[Garlic] Warning: could not start kill switch (error %d)\n", error);
}
