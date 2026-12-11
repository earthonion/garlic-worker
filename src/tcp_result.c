#include <ctype.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

#include "tcp_result.h"

static void set_error(char *out, size_t size, const char *message) {
    if (size) snprintf(out, size, "%s", message);
}

static void skip_space(const char **p) {
    while (**p && isspace((unsigned char)**p)) ++*p;
}

/* Scan a JSON string without interpreting untrusted data. Protocol field
 * names and the type value must be plain ASCII with no escapes. */
static int scan_string(const char **p, const char **start, size_t *length) {
    if (**p != '"') return -1;
    ++*p;
    *start = *p;
    while (**p && **p != '"') {
        if ((unsigned char)**p < 0x20) return -1;
        if (**p == '\\') {
            ++*p;
            if (**p == 'u') {
                for (int i = 0; i < 4; ++i) {
                    /* Check the next byte before advancing: a truncated
                     * escape must never move the cursor past the NUL. */
                    if ((*p)[1] == '\0') return -1;
                    ++*p;
                    if (!isxdigit((unsigned char)**p)) return -1;
                }
            } else if (!**p || !strchr("\"\\/bfnrt", **p)) return -1;
        }
        ++*p;
    }
    if (**p != '"') return -1;
    *length = (size_t)(*p - *start);
    ++*p;
    return 0;
}

static int equals(const char *start, size_t length, const char *value) {
    return length == strlen(value) && memcmp(start, value, length) == 0;
}

/* Only the small result_ack object is accepted. Unknown fields and duplicate
 * keys fail closed; this avoids substring parsing of malformed JSON. */
static int parse_ack(const char *json, int *ok, char *error, size_t error_size) {
    const char *p = json, *key, *value;
    size_t key_length, value_length;
    int seen_type = 0, seen_ok = 0, seen_error = 0, after_comma = 0;
    skip_space(&p);
    if (*p++ != '{') return -1;
    for (;;) {
        skip_space(&p);
        if (*p == '}') { if (after_comma) return -1; ++p; break; }
        after_comma = 0;
        if (scan_string(&p, &key, &key_length) < 0) return -1;
        skip_space(&p);
        if (*p++ != ':') return -1;
        skip_space(&p);
        if (equals(key, key_length, "type")) {
            if (seen_type++ || scan_string(&p, &value, &value_length) < 0 ||
                !equals(value, value_length, "result_ack")) return -1;
        } else if (equals(key, key_length, "ok")) {
            if (seen_ok++) return -1;
            if (strncmp(p, "true", 4) == 0) { *ok = 1; p += 4; }
            else if (strncmp(p, "false", 5) == 0) { *ok = 0; p += 5; }
            else return -1;
        } else if (equals(key, key_length, "error")) {
            if (seen_error++ || scan_string(&p, &value, &value_length) < 0) return -1;
            /* Never echo arbitrary server text: it may contain secrets or
             * characters unsafe for the status JSON built by callers. */
            if (equals(value, value_length, "Invalid job ID"))
                set_error(error, error_size, "Invalid job ID");
            else if (equals(value, value_length, "Job not found"))
                set_error(error, error_size, "Job not found");
            else if (equals(value, value_length, "Invalid result size"))
                set_error(error, error_size, "Invalid result size");
            else if (value_length >= 19 && memcmp(value, "Result zip invalid:", 19) == 0)
                set_error(error, error_size, "Result zip invalid");
            else set_error(error, error_size, "Result rejected by server");
        } else return -1;
        skip_space(&p);
        if (*p == ',') { ++p; after_comma = 1; continue; }
        if (*p == '}') { ++p; break; }
        return -1;
    }
    skip_space(&p);
    return *p == '\0' && seen_type && seen_ok ? 0 : -1;
}

int tcp_upload_result(tcp_conn_t *conn, const char *job_id, const char *path,
                      char *error, size_t error_size) {
    struct stat st;
    char msg[512], response[4096];
    int ok = 0;
    set_error(error, error_size, "Result upload failed");
    if (stat(path, &st) < 0 || st.st_size <= 0) return -1;
    if (snprintf(msg, sizeof(msg),
                 "{\"type\":\"result_start\",\"job_id\":\"%s\",\"size\":%lld}",
                 job_id, (long long)st.st_size) >= (int)sizeof(msg)) return -1;
    if (tcp_send_msg(conn, msg) < 0 || tcp_send_file(conn, path) < 0) {
        set_error(error, error_size, "Result upload interrupted");
        tcp_disconnect(conn);
        return -1;
    }
    if (tcp_recv_msg(conn, response, sizeof(response)) < 0) {
        set_error(error, error_size, "Result acknowledgement missing or interrupted");
        tcp_disconnect(conn);
        return -1;
    }
    set_error(error, error_size, "Result rejected by server");
    if (parse_ack(response, &ok, error, error_size) < 0) {
        set_error(error, error_size, "Malformed result acknowledgement");
        tcp_disconnect(conn);
        return -1;
    }
    if (!ok) return -1;
    set_error(error, error_size, "");
    return 0;
}
