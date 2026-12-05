#ifndef CONFIG_H
#define CONFIG_H

typedef struct {
    char server_host[256];
    int  server_port;
    char worker_key[256];
    int  poll_interval;
    int  connection_mode;  /* 0=http (default), 1=tcp */
    int  tcp_port;         /* default 9090 */
    char work_dir[256];
    int  kill_port;
    int  concurrent_workers;
    int  http_workers;
    int  save_workers;
} worker_config_t;

int config_load(const char *path, worker_config_t *cfg);

#endif
