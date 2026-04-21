#ifndef COMMON_H
#define COMMON_H

#include <stdint.h>
#include <stdbool.h>

// Network structures
#define IFNAMSIZ 16
#define ETH_ALEN 6

// BPF data structure
typedef struct {
    __u32 saddr;
    __u32 daddr;
    __u16 sport;
    __u16 dport;
    __u8 protocol;
    __u64 bytes;
    __u64 packets;
    __u64 ts;
    char comm[16];
} __attribute__((packed)) event_t;

// Protocol definitions
#define IPPROTO_TCP 6
#define IPPROTO_UDP 17
#define IPPROTO_ICMP 1

// Event types
typedef enum {
    EVENT_TCP_CONNECT = 1,
    EVENT_TCP_CLOSE = 2,
    EVENT_PACKET_IN = 3,
    EVENT_PACKET_OUT = 4,
    EVENT_RETRANS = 5,
} event_type_t;

#endif
