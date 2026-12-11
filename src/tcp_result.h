#ifndef TCP_RESULT_H
#define TCP_RESULT_H

#include <stddef.h>
#include "tcp.h"

/* Upload a result and require a valid, positive result_ack. Error text is
 * deliberately restricted to safe protocol categories for logs/status. */
int tcp_upload_result(tcp_conn_t *conn, const char *job_id, const char *path,
                      char *error, size_t error_size);

#endif
