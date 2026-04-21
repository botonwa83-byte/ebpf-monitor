# Makefile for eBPF monitor
CC ?= clang
CFLAGS ?= -Wall -Wextra -O2 -g -I./include
LDFLAGS ?= -lbpf -lelf

BPF_CFLAGS ?= -O2 -g -D__TARGET_ARCH_x86
LLVM_CLANG ?= clang

SRCDIR = src
OBJDIR = obj
BINDIR = bin
BPFDIR = $(OBJDIR)/bpf

TARGET = $(BINDIR)/ebpf-monitor

# Source files
USER_SOURCES = $(wildcard $(SRCDIR)/user/*.c)
USER_OBJECTS = $(USER_SOURCES:$(SRCDIR)/user/%.c=$(OBJDIR)/user/%.o)

BPF_SOURCE = $(SRCDIR)/bpf/main.c
BPF_OBJECT = $(BPFDIR)/main.o

.PHONY: all clean bpf user run install check-tools

all: bpf user

bpf: $(BPF_OBJECT)
	@echo "BPF object compiled: $<"

user: $(TARGET)
	@echo "User binary built: $<"

$(TARGET): $(USER_OBJECTS)
	@mkdir -p $(BINDIR)
	$(CC) $(CFLAGS) $(USER_OBJECTS) -o $@ $(LDFLAGS)

$(OBJDIR)/%.o: $(SRCDIR)/%.c
	@mkdir -p $(@D)
	$(CC) $(CFLAGS) -c $< -o $@

$(BPFDIR)/%.o: $(SRCDIR)/%.c
	@mkdir -p $(@D)
	$(LLVM_CLANG) $(BPF_CFLAGS) -target bpf -c $< -o $@

clean:
	rm -rf $(OBJDIR) $(BINDIR)

run: $(TARGET)
	sudo $(TARGET)

install: $(TARGET)
	install -m 755 $(TARGET) /usr/local/bin/

check-tools:
	@echo "Checking for required tools..."
	@command -v clang >/dev/null 2>&1 || \
		(echo "Error: clang not found"; exit 1)
	@command -v bpftool >/dev/null 2>&1 || \
		(echo "Error: bpftool not found"; exit 1)
	@command -v libbpf >/dev/null 2>&1 || \
		(echo "Error: libbpf not found"; exit 1)
	@echo "All required tools found!"

.PHONY: help
help:
	@echo "eBPF Monitor - Build System"
	@echo ""
	@echo "Targets:"
	@echo "  all         - Build BPF object and user binary (default)"
	@echo "  bpf         - Build BPF object only"
	@echo "  user        - Build user binary only"
	@echo "  clean       - Remove build artifacts"
	@echo "  run         - Build and run (requires sudo)"
	@echo "  install     - Install binary to /usr/local/bin"
	@echo "  check-tools - Verify required build tools"
	@echo "  help        - Show this help"
