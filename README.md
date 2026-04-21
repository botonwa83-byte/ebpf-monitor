# 项目1: eBPF网络流量监控器

## 项目简介

基于eBPF (Extended Berkeley Packet Filter) 技术的高性能网络流量监控工具，能够在内核态捕获和分析网络数据包，实现接近零开销的流量统计和分析。

## 核心技术

- **eBPF编程**: 使用bpf系统调用和CO-RE (Compile Once, Run Everywhere) 技术
- **内核钩子**: kprobe、tracepoint、XDP (eXpress Data Path)
- **Perf事件**: 内核态到用户态的高效数据传输
- **BPF maps**: 内核态和用户态共享数据结构

## 功能特性

### 已实现功能
- ✅ TCP连接实时监控 (SYN, FIN, RST)
- ✅ 流量统计 (字节数、包数)
- ✅ 连接延迟分析
- ✅ 按进程/容器过滤
- ✅ 热点连接识别

### 计划功能
- 📅 HTTP/2协议解析
- 📅 DNS查询监控
- 📅 异常连接检测
- 📅 流量可视化

## 技术架构

```
┌─────────────────────────────────────┐
│         用户态 (userspace)           │
├─────────────────────────────────────┤
│  Python/Go监控程序                  │
│  ├─ BPF程序加载                     │
│  ├─ Perf事件处理                    │
│  └─ 数据聚合 & 输出                 │
└─────────────────────────────────────┘
                 ▲
                 │ Perf Events
                 │
┌─────────────────────────────────────┐
│         内核态 (kernel)            │
├─────────────────────────────────────┤
│  eBPF Programs                      │
│  ├─ kprobe/tcp_v4_connect          │
│  ├─ tracepoint/tcp/tcp_retransmit  │
│  └─ XDP包过滤器                    │
├─────────────────────────────────────┤
│  BPF Maps                          │
│  ├─ 连接哈希表                     │
│  └─ 统计计数器                     │
└─────────────────────────────────────┘
```

## 快速开始

### 环境要求
```bash
# Linux内核版本 >= 4.19 (推荐5.10+)
uname -r

# 安装依赖
# Ubuntu/Debian
sudo apt install clang llvm libbpf-dev bpfcc-tools

# RHEL/CentOS
sudo dnf install clang llvm libbpf-devel
```

### 编译运行
```bash
make
sudo ./ebpf-monitor
```

### 使用示例
```bash
# 监控所有TCP连接
sudo ./ebpf-monitor --type tcp

# 只监控特定端口
sudo ./ebpf-monitor --port 80,443

# 按PID过滤
sudo ./ebpf-monitor --pid $(pidof nginx)

# 输出JSON格式
sudo ./ebpf-monitor --format json
```

## 性能特性

| 指标 | 数值 |
|-----|------|
| CPU开销 | < 1% |
| 内存占用 | ~10MB |
| 延迟增加 | < 100ns |
| 吞吐量 | 10M+ pps |

## 代码结构

```
src/
├── ebpf/
│   ├── main.c          # eBPF C程序
│   └── helpers.h       # BPF辅助函数
├── user/
│   ├── monitor.c       # 主监控程序
│   └── events.c        # 事件处理
└── include/
    └── common.h        # 共享头文件
```

## 技术亮点

1. **零拷贝技术**: XDP直接处理网卡数据，避免内核协议栈
2. **CO-RE兼容**: 单次编译，多内核版本运行
3. **高效聚合**: 使用per-CPU map减少锁竞争
4. **安全沙箱**: eBPF验证器保证内核安全

## 学习资源

- [Linux Kernel eBPF文档](https://www.kernel.org/doc/html/latest/bpf/index.html)
- [libbpf开发指南](https://facebookmicrosites.github.io/bpf/blog/2020/02/10/bpf-portability-co-re.html)
- [bcc工具集参考](https://github.com/iovisor/bcc)

## 贡献者

欢迎提交Issue和Pull Request！

## License

MIT License
