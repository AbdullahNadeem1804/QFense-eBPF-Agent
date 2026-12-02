CLANG ?= clang
BPFTOOL ?= bpftool
VMLINUX ?= /sys/kernel/btf/vmlinux
# Normalize absolute build paths in DWARF so checkouts at different locations
# produce the same binary for the same source and toolchain.
REPROFLAGS := -ffile-prefix-map=$(CURDIR)=.
CFLAGS := -g -Wall -O2 $(REPROFLAGS)
BPF_CFLAGS := -g -O2 $(REPROFLAGS)
LDFLAGS := -lbpf -lelf -lz

all: loader

# Generate CO-RE type definitions from the running kernel's BTF.
# Requires bpftool and a kernel built with CONFIG_DEBUG_INFO_BTF.
vmlinux.h:
	$(BPFTOOL) btf dump file $(VMLINUX) format c > $@

probe.skel.h: probe.bpf.c vmlinux.h probe.h
	$(CLANG) $(BPF_CFLAGS) -target bpf -D__TARGET_ARCH_x86 -I/usr/include -c probe.bpf.c -o probe.bpf.o
	bpftool gen skeleton probe.bpf.o > probe.skel.h

AGENT_SOURCES := loader.c adapters/common.c adapters/openssl.c \
                 adapters/boringssl.c adapters/gnutls.c adapters/go.c

loader: $(AGENT_SOURCES) probe.skel.h probe.h
	gcc $(CFLAGS) $(AGENT_SOURCES) -o loader $(LDFLAGS)

# Phase 1 follow-up POC: per-inode container-local OpenSSL attachment.
container_loader: container_loader.c probe.skel.h probe.h
	gcc $(CFLAGS) container_loader.c -o container_loader $(LDFLAGS)

clean:
	rm -f loader container_loader probe.bpf.o probe.skel.h vmlinux.h
