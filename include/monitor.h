#ifndef MONITOR_H
#define MONITOR_H

#include <stdbool.h>

// Monitor configuration
typedef struct {
    int monitor_tcp;
    int monitor_udp;
    int monitor_retrans;
    char filter_ip[16];
    int filter_port;
    int verbose;
} monitor_config_t;

// Statistics
typedef struct {
    uint64_t total_packets;
    uint64_t total_bytes;
    uint64_t tcp_connections;
    uint64_t retransmissions;
    uint64_t start_time;
} stats_t;

// Monitor functions
int monitor_init(monitor_config_t *config);
void monitor_cleanup(void);
int monitor_start(void);
void monitor_stop(void);
int monitor_get_stats(stats_t *stats);

// Filter functions
int set_ip_filter(const char *ip);
int set_port_filter(int port);
void clear_filters(void);

#endif
