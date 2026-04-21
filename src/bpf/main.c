/* SPDX-License-Identifier: GPL-2.0 */
/* BPF program for TCP connection tracking */
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/tcp.h>

#define MAX_ENTRIES 10240
#define MAX_COMM 16

// Event structure (matches user space)
struct event_t {
    __u32 saddr;
    __u32 daddr;
    __u16 sport;
    __u16 dport;
    __u8 protocol;
    __u64 bytes;
    __u64 packets;
    __u64 ts;
    char comm[MAX_COMM];
};

// BPF maps hash
struct {
    __uint(type, bpf_map_type) key;
    __uint(max_entries, MAX_ENTRIES);
} connections SEC(".maps");

struct {
    __uint(type, bpf_map_type) key;
    __uint(max_entries, MAX_ENTRIES);
    __type(value, struct event_t);
} events SEC(".maps");

struct {
    __uint(type, bpf_map_type) key;
    __uint(max_entries, 1);
    __type(value, __u64);
} stats SEC(".maps");

// Helper functions
static __always_inline void update_stats(__u64 bytes, __u64 packets) {
    __u64 *count = bpf_map_lookup_elem(&stats, &(int){0}, BPF_ANY);
    if (count) {
        __sync_fetch_and_add(count, bytes, __sync_seq_cst);
    }
}

static __always_inline void submit_event(struct __sk_buff *skb,
                                     __u32 saddr, __u32 daddr,
                                     __u16 sport, __u16 dport,
                                     __u8 protocol,
                                     __u64 bytes, __u64 packets) {
    struct event_t event = {};
    __u64 ts = bpf_ktime_get_ns();

    event.saddr = saddr;
    event.daddr = daddr;
    event.sport = sport;
    event.dport = dport;
    event.protocol = protocol;
    event.bytes = bytes;
    event.packets = packets;
    event.ts = ts;

    // Get command name from task_struct
    struct task_struct *task = (struct task_struct*)bpf_get_current_task();
    bpf_probe_read_kernel_str(task->comm, event.comm, sizeof(event.comm));

    // Submit event to perf buffer
    bpf_ringbuf_output(&events, &event, sizeof(event));
}

SEC("kprobe/tcp_v4_connect")
int bpf_tcp_connect(struct pt_regs *ctx,
                   struct sock *sk,
                   struct sockaddr *addr,
                   int addr_len) {
    // Only handle AF_INET connections
    if (!sk || !addr || addr->sa_family != AF_INET) {
        return 0;
    }

    struct sockaddr_in *sin = (struct sockaddr_in*)addr;
    __u32 daddr = sin->sin_addr.s_addr;
    __u16 dport = sin->sin_port;

    // Get source address from sock
    struct inet_sockaddr *inet = inet_sk(sk);
    __u32 saddr = inet->inet_saddr.s_addr;
    __u16 sport = inet->inet_sport;

    // Create event
    struct event_t event = {};
    event.saddr = saddr;
    event.daddr = daddr;
    event.sport = sport;
    event.dport = dport;
    event.protocol = IPPROTO_TCP;
    event.bytes = 0;
    event.packets = 1;
    event.ts = bpf_ktime_get_ns();

    bpf_ringbuf_output(&events, &event, sizeof(event));

    return 0;
}

SEC("kprobe/tcp_cleanup_rbuf")
int bpf_tcp_cleanup(struct pt_regs *ctx) {
    struct sock *sk = (struct sock*)PT_REGS_PARM1(ctx);
    if (!sk) {
        return 0;
    }

    struct inet_sockaddr *inet = inet_sk(sk);
    __u32 saddr = inet->inet_saddr.s_addr;
    __u32 daddr = inet->inet_daddr.s_addr;
    __u16 sport = inet->inet_sport;
    __u16 dport = inet->inet_dport;

    struct event_t event = {};
    event.saddr = saddr;
    event.daddr = daddr;
    event.sport = sport;
    event.dport = dport;
    event.protocol = IPPROTO_TCP;
    event.bytes = 0;
    event.packets = 0;
    event.ts = bpf_ktime_get_ns();

    bpf_ringbuf_output(&events, &event, sizeof(event));

    return 0;
}

SEC("kprobe/tcp_retransmit_skb")
int bpf_tcp_retransmit(struct pt_regs *ctx) {
    struct sock *sk = (struct sock*)PT_REGS_P1(ctx);
    struct sk_buff *skb = (struct sk_buff*)PT_REGS_P2(ctx);

    if (!sk || !skb) {
        return 0;
    }

    struct inet_sockaddr *inet = inet_sk(sk);
    __u32 saddr = inet->inet_saddr.s_addr;
    __u32 daddr = inet->inet_daddr.s_addr;
    __u16 sport = inet->inet_sport;
    __u16 dport = inet->inet_dport;

    __u64 *count = bpf_map_lookup_elem(&stats, &(int){1}, BPF_ANY);
    if (count) {
        __sync_fetch_and_add(count, 1, __sync_seq_cst);
    }

    struct event_t event = {};
    event.saddr = saddr;
    event.daddr = daddr;
    event.sport = sport;
    event.dport = dport;
    event.protocol = IPPROTO_TCP;
    event.bytes = 0;
    event.packets = 1;
    event.ts = bpf_ktime_get_ns();

    bpf_ringbuf_output(&events, &event, sizeof(event));

    return 0;
}

SEC("tracepoint/sock/inet_sock_local_out")
int bpf_packet_out(void *ctx) {
    // Tracepoint for outgoing packets
    return 0;
}

char _license[] SEC("license") = "GPL";
