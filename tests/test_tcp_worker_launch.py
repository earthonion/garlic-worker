#!/usr/bin/env python3
"""Compile the real TCP launcher with fault-injected pthread and allocation calls."""
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parent.parent
source = (root / 'src/ps5/worker.c').read_text()
marker = 'typedef struct {\n    worker_config_t cfg;\n    int index;\n} tcp_thread_args_t;'
assert source.count(marker) == 1
launcher = source[source.index(marker):]
prefix = r'''
#include <assert.h>
#include <setjmp.h>
#include <stddef.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "tcp_worker_stack.h"
#define MAX_PATH_LEN 1024
typedef struct { int concurrent_workers; char work_dir[MAX_PATH_LEN]; } worker_config_t;
static jmp_buf done;
static int mode, allocations, zero_attempts, other_created, waits, joined, direct_calls;
static void garlic_log(const char *fmt, ...) { (void)fmt; }
static void worker_tcp_connection(worker_config_t *cfg, int index) {
    (void)cfg; (void)index; ++direct_calls;
}
static void *test_calloc(size_t n, size_t size) {
    ++allocations;
    if (mode == 1 && allocations == 2) return NULL;
    return calloc(n, size);
}
static int test_attr(pthread_attr_t *attr) {
    if (mode == 2 && other_created && zero_attempts == 0) {
        ++zero_attempts;
        return 22;
    }
    return garlic_tcp_worker_attr(attr);
}
static int test_create(pthread_t *thread, const pthread_attr_t *attr,
                       void *(*start)(void *), void *arg) {
    (void)start;
    int index = *(int *)((char *)arg + offsetof(struct { worker_config_t cfg; int index; }, index));
    size_t stack = 0;
    assert(pthread_attr_getstacksize(attr, &stack) == 0);
    assert(stack == GARLIC_TCP_WORKER_STACK_BYTES);
    if (index == 0) {
        ++zero_attempts;
        if (mode == 3 && zero_attempts == 1) return 11;
    } else {
        assert(index == 1);
        ++other_created;
    }
    *thread = (pthread_t)(index + 1);
    free(arg); /* The fake thread never runs. */
    return 0;
}
static int test_detach(pthread_t thread) { assert(thread == (pthread_t)2); return 0; }
static int test_join(pthread_t thread, void **value) {
    (void)value;
    assert(thread == (pthread_t)1);
    ++joined;
    if (mode == 4) return 22;
    longjmp(done, 1);
}
static unsigned int test_sleep(unsigned int seconds) {
    if (seconds == 60) {
        assert(mode == 4);
        ++waits;
        longjmp(done, 1);
    }
    assert(seconds == 2);
    ++waits;
    return 0;
}
#define calloc test_calloc
#define garlic_tcp_worker_attr test_attr
#define pthread_create test_create
#define pthread_detach test_detach
#define pthread_join test_join
#define sleep test_sleep
'''
# Read the index through the known test copy of tcp_thread_args_t without
# invoking the worker or depending on a production header's full declarations.
suffix = r'''
int main(void) {
    worker_config_t cfg = {.concurrent_workers = 2};
    strcpy(cfg.work_dir, "/tmp/pr8-test");
    for (mode = 0; mode < 5; ++mode) {
        allocations = zero_attempts = other_created = waits = joined = direct_calls = 0;
        if (setjmp(done) == 0) worker_loop_tcp(&cfg);
        assert(other_created == 1 && joined == 1 && direct_calls == 0);
        assert(waits == (mode == 0 ? 0 : 1));
        assert(zero_attempts == (mode == 0 || mode == 1 || mode == 4 ? 1 : 2));
    }
    puts("TCP launch failure tests passed");
    return 0;
}
'''
with tempfile.TemporaryDirectory() as temp:
    path = Path(temp) / 'launch_test.c'
    path.write_text(prefix + launcher + suffix)
    binary = Path(temp) / 'launch_test'
    subprocess.run(['cc', '-std=gnu11', '-O1', '-Wall', '-Wextra', '-Werror',
                    '-Wno-unused-function', '-Wno-format-truncation', '-Isrc/ps5', str(path), '-o', str(binary), '-pthread'],
                   cwd=root, check=True)
    subprocess.run([str(binary)], cwd=root, check=True)
