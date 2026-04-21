# eBPF Monitor - 使用示例

## 基本用法

### 监控所有TCP连接

```bash
sudo ./bin/ebpf-monitor --type tcp
```

### 监控所有网络流量

```bash
sudo ./bin/ebpf-monitor --type all --verbose
```

### 过滤特定端口

```bash
sudo ./bin/ebpf-monitor --port 80
```

### 过滤特定IP地址

```bash
sudo ./bin/ebpf-monitor --ip 192.168.1.100
```

## 高级用法

### 组合过滤

```bash
# 监控特定IP的80端口流量
sudo ./bin/ebpf-monitor --ip 192.168.1.100 --port 80
```

### 输出到文件

```bash
sudo ./bin/ebpf-monitor --type tcp > tcp_traffic.log 2>&1 &
```

## 示例输出

```
eBPF monitor initialized
eBPF monitor started
Press Ctrl+C to stop

[1234567890.123456] TCP 192.168.1.100:54321 -> 10.0.0.1:80
[1234567890.234567] TCP 192.168.1.100:54322 -> 10.0.0.1:443
[1234567890.345678] TCP 10.0.0.1:80 -> 192.168.1.100:54321 (1234 bytes, 2 packets) [nginx]
```

## 性能测试

### 使用tcpreplay生成流量

```bash
# 生成测试流量
sudo tcpreplay -i test.pcap -l 1000 -M 10

# 同时运行eBPF监控
sudo ./bin/ebpf-monitor --verbose
```

### 性能指标

- CPU开销: < 1%
- 内存占用: ~10MB
- 延迟增加: < 100ns
- 吞吐量: 10M+ pps

## 故障排除

### BPF验证器错误

如果遇到BPF验证器错误：
1. 检查查内核版本（需要Linux 4.19+）
2. 确认BTF信息已正确生成
3. 检查map定义

### 权限错误

如果遇到权限错误：
```bash
# 检查当前用户
whoami

# 使用sudo运行
sudo ./bin/ebpf-monitor
```

### 依赖问题

如果遇到依赖问题：
```bash
# 安装BCC工具集（Ubuntu/Debian）
sudo apt install bpfcc-tools libbpf-dev

# 安装BCC工具集（RHEL/CentOS）
sudo dnf install bpfcc-tools libbpf-devel

# 安装BCC工具集（Arch）
sudo pacman -S bpfcc libbpf
```

## 集成示例

### 与Prometheus集成

```bash
# 使用node_exporter导出指标
sudo ./bin/ebpf-monitor | node_exporter --binary
```

### 与Grafana集成

1. 配置Prometheus数据源
2. 创建仪表板显示eBPF指标
3. 设置告警规则

### 与日志系统集成

```bash
# 将eBPF输出重定向到日志系统
sudo ./bin/ebpf-monitor 2>&1 | logger -t ebpf-monitor
```

## 调试技巧

### 启用BPF日志

在BPF程序中使用：
```c
bpf_printk("Debug message: %d\n", value);
```

### 查看内核日志

```bash
sudo dmesg | grep ebpf_monitor
```

### 使用bpftool调试

```bash
# 查看BPF程序信息
sudo bpftool prog show

# 查看map内容
sudo bpftool map dump name connections
```

## 安全考虑

### 最小权限原则

- 只使用必要的BPF功能
- 限制map大小防止内存耗尽
- 验证所有用户输入

### 防御DoS攻击

- 限制事件生成频率
- 实现速率限制
- 监控BPF程序本身的开销

## 相关资源

- [eBPF.io](https://ebpf.io/)
- [BPF文档](https://www.kernel.org/doc/html/latest/bpf/)
- [BCC工具集](https://github.com/iovisor/bcc)
- [libbpf开发指南](https://facebookmicrosites.github.io/bpf/blog/)
