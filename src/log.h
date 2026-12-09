#ifndef LOG_H
#define LOG_H

/* Initialize file logging — opens /data/garlic/log.txt for append */
void log_init(void);

/* Write to both stdout and log file */
void garlic_log(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

/* Flush log file to disk */
void log_flush(void);

/* Stream compressed log lines to TCP clients */
void log_stream_start(int port);

#endif
