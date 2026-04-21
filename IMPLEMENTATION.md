# 项目1: eBPF网络流量监控器 - 实现指南

## 项目概述

基于eBPF技术的内核级网络流量监控工具，实现接近零开销的流量统计和分析。

## 核心组件

### 1. eBPF程序 (src/bpf/main.c)
```c
// TCP连接跟踪
SEC("kprobe/tcp_v4_connect")
int BPF_KPROBE(trace_tcp_connect, struct pt_regs *ctx)

// 数据包追踪
SEC("kprobe/tcp_transmit_skb")
int BPF_KPROBE(trace_tcp_send, struct pt_regs *ctx)

// 延迟测量
SEC("kprobe/tcp_rcv_established")
int BPF_KPROBE(trace_tcp_recv, struct pt_regs *ctx)
```

### 2. 用户态控制程序 (src/monitor.c)
- BPF程序加载
- Perf事件处理
- 数据聚合和输出

### 3. 数据结构 (include/bpf_maps.h)
```c
struct bpf_data_t {
    __u32 saddr;
    __u32 daddr;
    __u16 sport;
    __u16 dport;
    __u64 bytes;
    __u64 packets;
    __u64 ts;
};
```

## 关键技术

### BPF Maps
- `connections`: 连接哈希表
- `stats`: 统计计数器
- `events`: Perf事件缓冲区

### 系统调用
```c
// 加载BPF程序
int bpf_prog_load(enum bpf_prog_type type, ...)

// 创建map
int bpf_map_create(enum bpf_map_type type, ...)

// 附加到kprobe
int bpf_prog_attach(...)
```

### Perf事件处理
```c
// 从perf buffer读取
perf_buffer_poll(buffer, timeout);

// 处理事件
handle_event(data, size);
```

## 实现步骤

1. **基础BPF程序**
   - 编写简单的kprobe
   - 实现Perf事件输出
   - 加载和卸载程序

2. **网络监控**
   - TCP连接追踪
   - 流量统计
   - 延迟测量

3. **用户态控制**
   - CLI参数解析
   - 数据格式化输出
   - 实时监控

4. **高级功能**
   - 进程/容器过滤
   - 协议识别
   - 热点检测

## 依赖库
- libbpf
- clang/llvm (用于编译BPF)

## 编译和运行
```bash
make
sudo ./bin/ebpf-monitor --type tcp
```

## 性能特性
- CPU开销: < 1%
- 内存占用: ~10MB
- 延迟增加: < 100ns
- 吞吐量: 10M+ pps

## CO-RE支持
使用libbpf CO-RE特性实现单次编译、多内核版本运行。

## 安全考虑
- BPF验证器保证内核安全
- 限制内存访问
- 无环和跳转
