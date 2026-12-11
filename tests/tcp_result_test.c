#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "tcp_result.h"

static const char *ack;
static int fail_send_message, fail_send_file, fail_receive;
static int sent_messages, sent_files, received_messages;
static int disconnects;

void tcp_disconnect(tcp_conn_t *conn) {
    ++disconnects;
    conn->connected = 0;
}

int tcp_send_msg(tcp_conn_t *conn, const char *msg) {
    (void)conn;
    assert(strstr(msg, "\"type\":\"result_start\"") != NULL);
    assert(strstr(msg, "\"size\":4") != NULL);
    ++sent_messages;
    return fail_send_message ? -1 : 0;
}

int tcp_send_file(tcp_conn_t *conn, const char *path) {
    (void)conn;
    assert(path != NULL);
    ++sent_files;
    return fail_send_file ? -1 : 0;
}

int tcp_recv_msg(tcp_conn_t *conn, char *buf, int size) {
    (void)conn;
    ++received_messages;
    if (fail_receive || !ack) return -1;
    assert(strlen(ack) < (size_t)size);
    strcpy(buf, ack);
    return (int)strlen(ack);
}

static void check(const char *response, int expected, const char *message) {
    tcp_conn_t conn = {0};
    char error[128];
    ack = response;
    sent_messages = sent_files = received_messages = 0;
    disconnects = 0;
    int result = tcp_upload_result(&conn, "test-job", "tests/.tcp-result-fixture",
                                   error, sizeof(error));
    /* The fixture is four bytes; the mock verifies the result_start size. */
    assert(result == expected);
    assert(strcmp(error, message) == 0);
    assert(sent_messages == 1 && sent_files == 1 && received_messages == 1);
    assert(disconnects == (response == NULL ||
           strcmp(message, "Malformed result acknowledgement") == 0 ||
           strcmp(message, "Result acknowledgement missing or interrupted") == 0));
}

int main(void) {
    /* The mock asserts the reported file size, so use a four-byte fixture. */
    FILE *f = fopen("tests/.tcp-result-fixture", "wb");
    assert(f && fwrite("data", 1, 4, f) == 4);
    fclose(f);
    check("{\"type\":\"result_ack\",\"ok\":true}", 0, "");
    check("{\"type\":\"result_ack\",\"ok\":false,\"error\":\"Invalid result size\"}",
          -1, "Invalid result size");
    check("{\"type\":\"result_ack\",\"ok\":false,\"error\":\"Result zip invalid: File is not a zip file\"}",
          -1, "Result zip invalid");
    check("{\"type\":\"result_ack\",\"ok\":false,\"error\":\"secret abc123\"}",
          -1, "Result rejected by server");
    check("{\"type\":\"result_ack\",\"ok\":false,\"error\":\"Bad \\u00e9\"}",
          -1, "Result rejected by server");
    check("{\"type\":\"result_ack\",\"ok\":tru}", -1, "Malformed result acknowledgement");
    check("{\"type\":\"result_ack\",\"ok\":false,}", -1, "Malformed result acknowledgement");
    check("{\"type\":\"job\",\"ok\":true}", -1, "Malformed result acknowledgement");
    check("{\"type\":\"result_ack\"}", -1, "Malformed result acknowledgement");
    check("{\"type\":\"result_ack\",\"ok\":true,\"ok\":false}", -1, "Malformed result acknowledgement");
    check("{\"type\":\"result_ack\",\"ok\":true,\"type\":\"result_ack\"}", -1,
          "Malformed result acknowledgement");
    check("{\"type\":\"result_ack\",\"ok\":true,\"error\":\"one\",\"error\":\"two\"}", -1,
          "Malformed result acknowledgement");
    check("{\"type\":\"other\",\"ok\":true}", -1, "Malformed result acknowledgement");
    check("{\"type\":\"result_ack\",\"ok\":\"true\"}", -1,
          "Malformed result acknowledgement");
    check("{\"type\":\"result_ack\",\"ok\":null}", -1,
          "Malformed result acknowledgement");
    check("{\"type\":\"result_ack\",\"ok\":true,\"error\":\"Bad \\u\"}", -1,
          "Malformed result acknowledgement");
    check("{\"type\":\"result_ack\",\"ok\":true,\"error\":\"Bad \\u1\"}", -1,
          "Malformed result acknowledgement");
    check("{\"type\":\"result_ack\",\"ok\":true,\"error\":\"Bad \\u12\"}", -1,
          "Malformed result acknowledgement");
    check("{\"type\":\"result_ack\",\"ok\":true,\"error\":\"Bad \\u123\"}", -1,
          "Malformed result acknowledgement");
    check("{\"type\":\"result_ack\",\"ok\":true,\"error\":\"Bad \\u12xz\"}", -1,
          "Malformed result acknowledgement");
    check("{\"type\":\"result_ack\",\"ok\":true,\"error\":\"unterminated}", -1,
          "Malformed result acknowledgement");
    check("{\"type\":\"result_ack\",\"ok\":true,\"error\":\"bad \\q\"}", -1,
          "Malformed result acknowledgement");
    check("{\"type\":\"result_ack\",\"ok\":true,\"error\":\"bad\nline\"}", -1,
          "Malformed result acknowledgement");
    check("{\"type\":\"result_ack\",\"ok\":true,\"error\":\"Bad \\u12", -1,
          "Malformed result acknowledgement");
    check(NULL, -1, "Result acknowledgement missing or interrupted");
    fail_receive = 1;
    check("{\"type\":\"result_ack\",\"ok\":true}", -1,
          "Result acknowledgement missing or interrupted");
    fail_receive = 0;
    fail_send_file = 1;
    disconnects = 0;
    {
        tcp_conn_t conn = {0};
        char error[128];
        assert(tcp_upload_result(&conn, "test-job", "tests/.tcp-result-fixture",
                                 error, sizeof(error)) == -1);
        assert(strcmp(error, "Result upload interrupted") == 0);
        assert(disconnects == 1);
    }
    remove("tests/.tcp-result-fixture");
    puts("TCP result acknowledgement tests passed");
    return 0;
}
