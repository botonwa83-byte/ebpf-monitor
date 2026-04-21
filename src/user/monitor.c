#include "../include/common.h"
#include "../include/monitor.h"
#include <linux/bpf.h>
#include <linux/perf_event.h>
#include <bpf/libbpf.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <time.h>
#include <arpa/inet.h>
#include <signal.h>

#define MAP_SIZE 1024
#define PERF_BUFFER_PAGES 64

static volatile int running = 1;
static struct bpf_object *bpf_obj = NULL;
static struct bpf_map *events_map = NULL;
static struct bpf_map *stats_map = NULL;

static stats_t g_stats = {};

static void signal_handler(int sig) {
    (void)sig;
    running = 0;
}

static void print_ip(uint32_t ip) {
    struct in_addr addr;
    addr.s_addr = ip;
    printf("%s", inet_ntoa(addr));
}

static void handle_event(void *ctx, int cpu, void *data, size_t data_sz) {
    const struct event_t *e = data;

    if (data_sz < sizeof(*e)) {
        printf("Invalid event size\n");
        return;
    }

    printf("[%ld.%06ld] ", e->ts / 1000000000, e->ts % 1000000000);

    switch (e->protocol) {
        case IPPROTO_TCP:
            printf("TCP ");
            break;
        case IPPROTO_UDP:
            printf("UDP ");
            break;
        case IPPROTO_ICMP:
            printf("ICMP ");
            break;
        default:
            printf("PROTO-%d ", e->protocol);
    }

    print_ip(e->saddr);
    printf(":%d -> ", ntohs(e->sport));
    print_ip(e->daddr);
    printf(":%d ", ntohs(e->dport));

    if (e->bytes > 0) {
        printf("(%lu bytes, %lu packets)", e->bytes, e->packets);
    }

    if (e->comm[0] != '\0') {
        printf(" [%s]", e->comm);
    }

    printf("\n");
}

static int load_bpf_program(void) {
    struct bpf_program_load_program_opts opts = {
        .sz = sizeof(opts),
        .log_level = LIBBPF_LOG_LEVEL_DEBUG,
    };

    // Load BPF object file
    bpf_obj = bpf_object__open("src/bpf/main.o");
    if (!bpf_obj) {
        fprintf(stderr, "Failed to open BPF object: %s\n", strerror(errno));
        return -1;
    }

    // Load BPF programs
    if (bpf_object__load(bpf_obj, &opts)) {
        fprintf(stderr, "Failed to load BPF programs: %s\n", strerror(errno));
        bpf_object__close(bpf_obj);
        return -1;
    }

    // Get maps
    events_map = bpf_object__find_map_by_name(bpf_obj, "events");
    stats_map = bpf_object__find_map_by_name(bpf_obj, "stats");

    if (!events_map || !stats_map) {
        fprintf(stderr, "Failed to find BPF maps\n");
        bpf_object__close(bpf_obj);
        return -1;
    }

    return 0;
}

static int setup_perf_buffer(struct perf_buffer **pb) {
    struct perf_event_attr attr = {};
    struct perf_buffer_opts pb_opts = {};
    int err;

    perf_buffer__init(pb, &pb_opts);
    perf_event_attr__init(&attr, pb);

    err = perf_buffer__open(pb, &attr);
    if (err) {
        fprintf(stderr, "Failed to open perf buffer: %d\n", err);
        return -1;
    }

    // Attach BPF programs to perf buffers
    err = perf_buffer__mmap(*pb);
    if (err) {
        fprintf(stderr, "Failed to mmap perf buffer: %d\n", err);
        return -1;
    }

    return 0;
}

static int attach_kprobes(void) {
    struct bpf_program *prog;
    int err;

    bpf_object__for_each_program(bpf_obj, prog) {
        // Attach all kprobes
        struct bpf_link *link = bpf_program__attach(prog, NULL);
        if (!link) {
            fprintf(stderr, "Failed to attach program %s\n", bpf_program__name(prog));
            return -1;
        }

        // Don't close the link, we need it for cleanup
        bpf_link__destroy(link);
    }

    return 0;
}

int monitor_init(monitor_config_t *config) {
    if (load_bpf_program() < 0) {
        return -1;
    }

    if (attach_kprobes() < 0) {
        bpf_object__close(bpf_obj);
        return -1;
    }

    g_stats.start_time = time(NULL);
    printf("eBPF monitor initialized\n");
    return 0;
}

void monitor_cleanup(void) {
    if (bpf_obj) {
        bpf_object__close(bpf_obj);
    }

    printf("eBPF monitor cleaned up\n");
}

int monitor_start(void) {
    struct perf_buffer *pb = NULL;
    int err;

    if (setup_perf_buffer(&pb) < 0) {
        return -1;
    }

    // Setup signal handlers
    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);

    printf("eBPF monitor started\n");
    printf("Press Ctrl+C to stop\n\n");

    // Main event loop
    while (running) {
        err = perf_buffer__poll(pb, 100);
        if (err < 0 && err != -EINTR) {
            fprintf(stderr, "Error polling perf buffer: %d\n", err);
            break;
        }

        // Handle events
        err = perf_buffer__consume(pb, handle_event, NULL, NULL);
        if (err < 0 && err != -EAGAIN) {
            fprintf(stderr, "Error consuming perf buffer: %d\n", err);
            break;
        }
    }

    perf_buffer__free(pb);
    printf("eBPF monitor stopped\n");
    return 0;
}

void monitor_stop(void) {
    running = 0;
}

int monitor_get_stats(stats_t *stats) {
    if (!stats) {
        return -1;
    }

    // Read stats from BPF map
    uint64_t key = 0;
    uint64_t value;
    int err = bpf_map_lookup_elem(stats_map, &key, sizeof(key), &value, sizeof(value), 0);
    if (err == 0) {
        stats->tcp_connections = value;
    }

    stats->start_time = g_stats.start_time;
    return 0;
}

int set_ip_filter(const char *ip) {
    // TODO: Implement IP filtering
    return 0;
}

int set_port_filter(int port) {
    // TODO: Implement port filtering
    return 0;
}

void clear_filters(void) {
    // TODO: Clear all filters
}
