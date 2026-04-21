#include "include/monitor.h"
#include "include/common.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <getopt.h>
#include <signal.h>
#include <unistd.h>

static void print_usage(const char *prog) {
    printf("ebpf-monitor - eBPF Network Traffic Monitor\n\n");
    printf("Usage: %s [OPTIONS]\n\n", prog);
    printf("Options:\n");
    printf("  -t, --type TYPE      Monitor type (tcp, udp, all) (default: all)\n");
    printf("  -i, --ip IP         Filter by IP address\n");
    printf("  -p, --port PORT     Filter by port number\n");
    printf("  -v, --verbose        Enable verbose output\n");
    printf("  -h, --help           Show this help message\n");
    printf("\nExamples:\n");
    printf("  %s --type tcp\n", prog);
    printf("  %s --port 80\n", prog);
    printf("  %s --ip 192.168.1.1\n", prog);
}

static void print_stats(void) {
    stats_t stats;
    if (monitor_get_stats(&stats) == 0) {
        time_t now = time(NULL);
        double elapsed = difftime(now, stats.start_time);

        printf("\n=== Statistics ===\n");
        printf("Runtime: %.0f seconds\n", elapsed);
        printf("TCP connections: %lu\n", stats.tcp_connections);
        printf("===================\n");
    }
}

static void signal_handler(int sig) {
    (void)sig;
    printf("\n");
    print_stats();
    monitor_stop();
}

int main(int argc, char *argv[]) {
    monitor_config_t config = {
        .monitor_tcp = 1,
        .monitor_udp = 1,
        .monitor_retrans = 1,
        .verbose = 0,
    };

    int opt;
    static struct option long_options[] = {
        {"type",   required_argument, 0, 't'},
        {"ip",     required_argument, 0, 'i'},
        {"port",   required_argument, 0, 'p'},
        {"verbose", no_argument,       0, 'v'},
        {"help",    no_argument,       0, 'h'},
        {0, 0, 0, 0}
    };

    while ((opt = getopt_long(argc, argv, "t:i:p:vh",
                           long_options, NULL)) != -1) {
        switch (opt) {
            case 't':
                if (strcmp(optarg, "tcp") == 0) {
                    config.monitor_tcp = 1;
                    config.monitor_udp = 0;
                } else if (strcmp(optarg, "udp") == 0) {
                    config.monitor_tcp = 0;
                    config.monitor_udp = 1;
                } else if (strcmp(optarg, "all") == 0) {
                    config.monitor_tcp = 1;
                    config.monitor_udp = 1;
                } else {
                    fprintf(stderr, "Invalid type: %s\n", optarg);
                    return 1;
                }
                break;

            case 'i':
                if (set_ip_filter(optarg) < 0) {
                    fprintf(stderr, "Failed to set IP filter\n");
                    return 1;
                }
                strncpy(config.filter_ip, optarg, sizeof(config.filter_ip) - 1);
                break;

            case 'p':
                config.filter_port = atoi(optarg);
                if (config.filter_port <= 0 || config.filter_port > 65535) {
                    fprintf(stderr, "Invalid port number\n");
                    return 1;
                }
                if (set_port_filter(config.filter_port) < 0) {
                    fprintf(stderr, "Failed to set port filter\n");
                    return 1;
                }
                break;

            case 'v':
                config.verbose = 1;
                break;

            case 'h':
            default:
                print_usage(argv[0]);
                return opt == 'h' ? 0 : 1;
        }
    }

    // Setup signal handlers
    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);

    // Initialize monitor
    printf("Initializing eBPF monitor...\n");
    if (monitor_init(&config) < 0) {
        fprintf(stderr, "Failed to initialize monitor\n");
        return 1;
    }

    // Start monitoring
    printf("Starting eBPF monitor...\n");
    if (monitor_start() < 0) {
        fprintf(stderr, "Monitor failed\n");
        monitor_cleanup();
        return 1;
    }

    // Cleanup
    monitor_cleanup();

    printf("✅ eBPF monitor finished\n");
    return 0;
}
