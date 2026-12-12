#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

static char test_log_path[1024];
static int fail_open, fail_archive_open, fail_temp_open, fail_mkdir, fail_write;
static int fail_archive_write, fail_rename, partial_write, interrupt_write;
static int partial_copy, interrupt_copy, archive_fd_for_test = -1;
static int test_open(const char *path, int flags, ...);
static int test_rename(const char *old_path, const char *new_path);
static int __attribute__((unused)) test_link(const char *old_path, const char *new_path);
static int test_mkdir(const char *path, mode_t mode);
static ssize_t test_write(int fd, const void *buf, size_t size);
#define LOG_PATH test_log_path
#define open test_open
#define rename test_rename
#define link test_link
#define mkdir test_mkdir
#define write test_write
#include "../src/log.c"
#undef open
#undef rename
#undef link
#undef mkdir
#undef write

static int test_open(const char *path, int flags, ...) {
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list args;
        va_start(args, flags);
        mode = (mode_t)va_arg(args, int);
        va_end(args);
    }
    if (fail_open && strcmp(path, test_log_path) == 0) {
        fail_open--;
        errno = EACCES;
        return -1;
    }
    if (fail_archive_open && strstr(path, "/logs/log-") && (flags & O_EXCL)) {
        fail_archive_open--;
        errno = EACCES;
        return -1;
    }
    if (fail_temp_open && strstr(path, ".rotation-tmp") && (flags & O_EXCL)) {
        fail_temp_open--;
        errno = EACCES;
        return -1;
    }
    int fd = open(path, flags, mode);
    if (fd >= 0 && strstr(path, "/logs/log-") && (flags & O_EXCL))
        archive_fd_for_test = fd;
    return fd;
}
/* PS5 may reject hard links even when ordinary files and directories work.
 * Any accidental reintroduction of link() must fail this regression. */
static int test_link(const char *old_path, const char *new_path) {
    (void)old_path; (void)new_path;
    abort();
}
static int test_rename(const char *old_path, const char *new_path) {
    if (fail_rename) { fail_rename--; errno = EACCES; return -1; }
    return rename(old_path, new_path);
}
static int test_mkdir(const char *path, mode_t mode) {
    if (fail_mkdir) { fail_mkdir--; errno = EACCES; return -1; }
    return mkdir(path, mode);
}
static ssize_t test_write(int fd, const void *buf, size_t size) {
    if (fd == archive_fd_for_test) {
        if (interrupt_copy) { interrupt_copy--; errno = EINTR; return -1; }
        if (fail_archive_write) { fail_archive_write--; errno = EIO; return -1; }
        if (partial_copy && size > 1) { partial_copy--; size = 1; }
    }
    if (fd == g_log_fd) {
        if (interrupt_write) { interrupt_write--; errno = EINTR; return -1; }
        if (fail_write) { fail_write--; errno = EIO; return -1; }
        if (partial_write && size > 1) { partial_write--; size = 1; }
    }
    return write(fd, buf, size);
}
static char *read_all(const char *path, size_t *size) {
    FILE *file = fopen(path, "rb");
    assert(file);
    assert(fseek(file, 0, SEEK_END) == 0);
    long length = ftell(file);
    assert(length >= 0 && fseek(file, 0, SEEK_SET) == 0);
    char *data = malloc((size_t)length + 1);
    assert(data && fread(data, 1, (size_t)length, file) == (size_t)length);
    data[length] = 0;
    fclose(file);
    *size = (size_t)length;
    return data;
}
static void path(char *out, size_t capacity, const char *base, const char *suffix) {
    int length = snprintf(out, capacity, "%s/%s", base, suffix);
    assert(length > 0 && (size_t)length < capacity);
}
static void reset(const char *base) {
    if (g_log_fd >= 0) close(g_log_fd);
    g_log_fd = -1;
    g_log_size = 0;
    g_rotation_warning_reported = 0;
    g_last_message[0] = 0;
    g_repeat_count = 0;
    fail_open = fail_archive_open = fail_temp_open = fail_mkdir = fail_write = 0;
    fail_archive_write = fail_rename = partial_write = interrupt_write = 0;
    partial_copy = interrupt_copy = 0; archive_fd_for_test = -1;
    path(test_log_path, sizeof(test_log_path), base, "log.txt");
}
static void fill_active(size_t length) {
    int fd = open(test_log_path, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    assert(fd >= 0 && ftruncate(fd, (off_t)length) == 0);
    close(fd);
}
static int exists(const char *base, const char *name) {
    char target[1024];
    path(target, sizeof(target), base, name);
    return access(target, F_OK) == 0;
}
static int remove_entry(const char *name, const struct stat *st, int type, struct FTW *ftw) {
    (void)st; (void)type; (void)ftw;
    return remove(name);
}
static void finish_case(const char *base) {
    if (g_log_fd >= 0) close(g_log_fd);
    g_log_fd = -1;
    assert(nftw(base, remove_entry, 16, FTW_DEPTH | FTW_PHYS) == 0);
}
static void case_dir(char *out) {
    strcpy(out, "/tmp/garlic-log-rotation-XXXXXX");
    assert(mkdtemp(out));
    reset(out);
}
static void test_threshold_and_numbering(void) {
    char base[1024]; case_dir(base);
    log_init();
    garlic_log("below\n");
    assert(!exists(base, "logs/log-1.txt"));
    fill_active(LOG_ROTATE_SIZE - 4);
    log_init();
    garlic_log("abc\n");
    assert(exists(base, "logs/log-1.txt"));
    garlic_log("fresh\n");
    fill_active(LOG_ROTATE_SIZE);
    log_init();
    assert(exists(base, "logs/log-2.txt"));
    fill_active(LOG_ROTATE_SIZE);
    log_init();
    assert(exists(base, "logs/log-3.txt"));
    size_t length;
    char *data = read_all(test_log_path, &length);
    assert(length == 0);
    free(data);
    finish_case(base);
}
static void test_restart_and_gaps(void) {
    char base[1024], filename[1024]; case_dir(base);
    path(filename, sizeof(filename), base, "logs"); assert(mkdir(filename, 0755) == 0);
    path(filename, sizeof(filename), base, "logs/log-1.txt");
    int fd = open(filename, O_CREAT | O_WRONLY | O_EXCL, 0644);
    assert(fd >= 0 && write(fd, "keep", 4) == 4); close(fd);
    path(filename, sizeof(filename), base, "logs/log-3.txt");
    fd = open(filename, O_CREAT | O_WRONLY | O_EXCL, 0644);
    assert(fd >= 0 && write(fd, "stay", 4) == 4); close(fd);
    fill_active(LOG_ROTATE_SIZE + 1);
    log_init();
    assert(exists(base, "logs/log-4.txt") && !exists(base, "logs/log-2.txt"));
    size_t length; char *data;
    path(filename, sizeof(filename), base, "logs/log-1.txt");
    data = read_all(filename, &length); assert(length == 4 && !memcmp(data, "keep", 4)); free(data);
    path(filename, sizeof(filename), base, "logs/log-3.txt");
    data = read_all(filename, &length); assert(length == 4 && !memcmp(data, "stay", 4)); free(data);
    finish_case(base);
}
static void test_failures_and_recovery(void) {
    char base[1024]; case_dir(base);
    fill_active(LOG_ROTATE_SIZE);
    fail_mkdir = 1; log_init();
    assert(exists(base, "log.txt") && !exists(base, "logs/log-1.txt"));
    int warning_pair[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, warning_pair) == 0);
    g_clients[0] = warning_pair[0];
    g_rotation_warning_reported = 0;
    fail_archive_open = 1; garlic_log("archive open failure\n");
    assert(fail_archive_open == 0);
    char warning_stream[256] = {0};
    ssize_t warning_count = read(warning_pair[1], warning_stream, sizeof(warning_stream));
    assert(warning_count > 0 && strstr(warning_stream, "Warning: log rotation archive creation"));
    close(warning_pair[0]); close(warning_pair[1]); g_clients[0] = -1;
    assert(exists(base, "log.txt") && !exists(base, "logs/log-1.txt"));
    fail_archive_write = 1; garlic_log("archive copy failure\n");
    assert(fail_archive_write == 0);
    assert(exists(base, "log.txt") && !exists(base, "logs/log-1.txt"));
    fail_temp_open = 1; garlic_log("temporary open failure\n");
    assert(fail_temp_open == 0);
    assert(exists(base, "log.txt") && !exists(base, "logs/log-1.txt"));
    fail_rename = 1; garlic_log("rename failure\n");
    assert(fail_rename == 0);
    assert(exists(base, "log.txt") && !exists(base, "logs/log-1.txt"));
    garlic_log("recovered\n");
    assert(exists(base, "log.txt") && exists(base, "logs/log-1.txt"));
    size_t length; char *data;
    char archive[1024]; path(archive, sizeof(archive), base, "logs/log-1.txt");
    data = read_all(archive, &length);
    assert(strstr(data + LOG_ROTATE_SIZE, "archive open failure\n") &&
           strstr(data + LOG_ROTATE_SIZE, "rename failure\n") &&
           strstr(data + LOG_ROTATE_SIZE, "Warning: log rotation"));
    free(data);
    reset(base);
    fail_open = 1; log_init();
    assert(g_log_fd < 0);
    garlic_log("after open failure\n");
    data = read_all(test_log_path, &length);
    assert(strstr(data, "after open failure\n")); free(data);
    fail_write = 1; garlic_log("write fails\n");
    garlic_log("after write failure\n");
    data = read_all(test_log_path, &length);
    assert(!strstr(data, "write fails\n") && strstr(data, "after write failure\n")); free(data);
    finish_case(base);
}

static void test_stream_repeat_and_short_writes(void) {
    char base[1024]; case_dir(base);
    fill_active(LOG_ROTATE_SIZE - 6);
    log_init();
    int pair[2]; assert(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
    g_clients[0] = pair[0];
    partial_write = 1; interrupt_write = 1;
    partial_copy = 1; interrupt_copy = 1;
    garlic_log("record\n");
    garlic_log("repeat\n"); garlic_log("repeat\n"); garlic_log("repeat\n");
    log_flush();
    shutdown(pair[0], SHUT_WR);
    char stream[128] = {0}; ssize_t received = read(pair[1], stream, sizeof(stream));
    assert(received > 0 && strstr(stream, "record\nrepeat\n[x3]\n"));
    size_t length; char *archived;
    char archive[1024]; path(archive, sizeof(archive), base, "logs/log-1.txt");
    archived = read_all(archive, &length);
    assert(length == LOG_ROTATE_SIZE + 1 && !strcmp(archived + LOG_ROTATE_SIZE - 6, "record\n"));
    free(archived);
    char *active = read_all(test_log_path, &length);
    assert(!strcmp(active, "repeat\n[x3]\n")); free(active);
    close(pair[0]); close(pair[1]); g_clients[0] = -1;
    finish_case(base);
}
static void *thread_logs(void *arg) {
    int id = (int)(intptr_t)arg;
    for (int i = 0; i < 100000; i++) garlic_log("T%d:%05d\n", id, i);
    return NULL;
}
static void test_concurrent_records(void) {
    char base[1024]; case_dir(base); log_init();
    pthread_t threads[4];
    for (int i = 0; i < 4; i++) assert(pthread_create(&threads[i], NULL, thread_logs, (void *)(intptr_t)i) == 0);
    for (int i = 0; i < 4; i++) assert(pthread_join(threads[i], NULL) == 0);
    log_flush();
    /* 400,000 unique records must appear exactly once across multiple rotations. */
    unsigned char *seen = calloc(400000, 1); assert(seen);
    for (int index = 0; ; index++) {
        char filename[1024];
        if (index == 0) strcpy(filename, test_log_path);
        else { char suffix[64]; snprintf(suffix, sizeof(suffix), "logs/log-%d.txt", index);
               path(filename, sizeof(filename), base, suffix); }
        if (access(filename, F_OK) != 0 && index > 0) { assert(index >= 4); break; }
        size_t length; char *data = read_all(filename, &length);
        char *save = NULL;
        for (char *line = strtok_r(data, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
            int thread, record;
            assert(sscanf(line, "T%d:%d", &thread, &record) == 2);
            assert(thread >= 0 && thread < 4 && record >= 0 && record < 100000);
            int slot = thread * 100000 + record;
            assert(!seen[slot]); seen[slot] = 1;
        }
        free(data);
        assert(index < 8);
    }
    for (int i = 0; i < 400000; i++) assert(seen[i]);
    free(seen);
    finish_case(base);
}
int main(void) {
    int quiet = open("/dev/null", O_WRONLY);
    assert(quiet >= 0 && dup2(quiet, STDOUT_FILENO) == STDOUT_FILENO);
    close(quiet);
    test_threshold_and_numbering();
    test_restart_and_gaps();
    test_failures_and_recovery();
    test_stream_repeat_and_short_writes();
    test_concurrent_records();
    fprintf(stderr, "log rotation tests passed\n");
    return 0;
}
