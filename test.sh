#!/bin/bash

# eBPF Monitor 测试脚本

set -e

echo "=== eBPF Monitor 测试 ==="
echo ""

# 检查必需工具
echo "检查必需工具..."
command -v clang >/dev/null 2>&1 || { echo "错误: 找不到 clang"; exit 1; }
command -v bpftool >/dev/null 2>&1 || { echo "错误: 找不到 bpftool"; exit 1; }
command -v libbpf >/dev/null 2>&1 || { echo "错误: 找不到 libbpf"; exit 1; }
echo "✅ 所有工具已安装"
echo ""

# 编译BPF程序
echo "编译BPF程序..."
make bpf || {
    echo "错误: BPF编译失败"
    exit 1
}
echo "✅ BPF程序编译成功"
echo ""

# 编译用户态程序
echo "编译用户态程序..."
make user || {
    echo "错误: 用户态程序编译失败"
    exit 1
}
echo "✅ 用户态程序编译成功"
echo ""

echo "=== 编译完成 ==="
echo ""
echo "二进制文件:"
ls -lh bin/
echo ""

echo "使用示例:"
echo "  # 运行监控（需要root权限）"
echo "  sudo make run"
echo ""
echo "  # 或者直接运行"
echo "  sudo ./bin/ebpf-monitor"
echo ""
echo "  # 查看帮助"
echo "  ./bin/ebpf-monitor --help"
