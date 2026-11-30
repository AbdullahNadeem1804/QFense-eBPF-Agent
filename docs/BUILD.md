# Build guide

QFense has two build products:

1. `core-agent/loader` — a statically linked CO-RE userspace binary that links
   dynamically against `libbpf`, `libelf` and `zlib`.
2. `qfense-core` — a minimal Ubuntu 22.04 runtime image containing the loader.

The Python control plane and tools are interpreted and require no compile step.

## 1. Build inputs

| Input | Source | Version used for `v1.0.0-rc1` |
|---|---|---|
| C compiler | gcc | Ubuntu 22.04 gcc 11.4.0 |
| BPF compiler | clang | 14.0.0 |
| BPF loader library | libbpf-dev | 0.5.0-1ubuntu22.04.1 |
| ELF library | libelf-dev | Ubuntu 22.04 |
| compression | zlib1g-dev | Ubuntu 22.04 |
| skeleton generator | bpftool | 5.15.224 |
| kernel BTF | `/sys/kernel/btf/vmlinux` | 5.15.0-204-generic |
| runtime base | `ubuntu:22.04` | digest recorded in the release manifest |

The agent's source tree is committed. Generated artifacts (`vmlinux.h`,
`probe.skel.h`, `probe.bpf.o`, `loader`, `container_loader`) are deliberately
ignored by Git because they depend on the running kernel's BTF.

## 2. Build the agent

```bash
cd core-agent
make
```

or from the repository root:

```bash
make -C core-agent
```

The Makefile performs these steps:

```text
bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h
clang -g -O2 -target bpf -D__TARGET_ARCH_x86 -I/usr/include -c probe.bpf.c -o probe.bpf.o
bpftool gen skeleton probe.bpf.o > probe.skel.h
gcc -g -Wall -O2 -lbpf -lelf -lz loader.c adapters/*.c -o loader
```

Every compile uses `-ffile-prefix-map=$(CURDIR)=.` so DWARF does not embed the
absolute checkout path. This makes builds from different directories more
comparable; it does not guarantee bit-identical binaries across toolchains or
kernel BTF versions.

Verify:

```bash
./loader --list-adapters
./loader --classify /lib/x86_64-linux-gnu/libcrypto.so.3
```

`--list-adapters` must print `openssl`, `boringssl`, `gnutls`, `go`.

## 3. Build the container image

```bash
docker build -t qfense-core:v1.0.0-rc1 core-agent
```

The Dockerfile:

- starts from `ubuntu:22.04`;
- installs only `libbpf0`, `libelf1` and `zlib1g` with
  `--no-install-recommends`;
- removes apt lists and caches;
- copies the loader with mode 0755;
- sets explicit OCI labels and `ENTRYPOINT ["/app/loader"]`;
- adds a `HEALTHCHECK` that runs `/app/loader --list-adapters`.

Record the image identity:

```bash
docker inspect --format '{{.Id}}' qfense-core:v1.0.0-rc1
docker inspect --format '{{json .RepoDigests}}' qfense-core:v1.0.0-rc1
docker history --no-trunc qfense-core:v1.0.0-rc1
```

The image ID is content-addressed. Rebuilding on a different day may produce a
different ID because the base-image tag is mutable and Docker records creation
metadata. For the Phase 8 validation the exact image built from the release
commit was imported and deployed; the digest is in
[`evidence/phase8/image.txt`](evidence/phase8/image.txt) and
[`release/RELEASE-MANIFEST.json`](../release/RELEASE-MANIFEST.json).

To pin the base image for a stricter rebuild, replace `FROM ubuntu:22.04` with
the digest recorded in the manifest.

## 4. Reproducible release archive

The release script creates a source archive from the tag and a checksum file:

```bash
bash scripts/release.sh v1.0.0-rc1
```

This writes, outside the repository:

```text
~/qfense-release/qfense-1.0.0-rc1.tar.gz
~/qfense-release/SHA256SUMS
~/qfense-release/RELEASE-MANIFEST.json
```

The archive is produced with `git archive`, so it contains exactly the tracked
files at the tag (no generated binaries, databases, spools or local secrets).
Because it excludes the loader, a consumer must run `make -C core-agent` as
documented above. This is intentional: the loader is kernel-BTF-specific.

Verify an archive:

```bash
cd ~/qfense-release
sha256sum -c SHA256SUMS
mkdir -p verify && tar -xzf qfense-1.0.0-rc1.tar.gz -C verify
cd verify/QFense-eBPF-Agent
make -C core-agent
```

## 5. Build troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `bpftool: command not found` | bpftool missing | install `linux-tools-$(uname -r)` or `bpftool` |
| `vmlinux.h` generation fails | no BTF | use a kernel with `CONFIG_DEBUG_INFO_BTF`; a BTF file from another kernel is not valid for this host |
| `fatal error: bpf/libbpf.h` | libbpf headers missing | install `libbpf-dev` |
| `cannot find -lbpf` | runtime/development mismatch | install the matching `libbpf0`/`libbpf-dev` |
| loader starts but attaches nothing | wrong `--host-lib` or no workload mapped | run `--classify` on the exact object and check `--list-adapters` |
| `uprobe perf_event_open() failed: Permission denied` | capability/paranoid restriction | use the documented capability set; see [SECURITY.md](SECURITY.md) |
| image not found by the DaemonSet | `imagePullPolicy: Never` and image not imported | import into the K3s containerd store |

## 6. What is not reproducible

- Kernel BTF and compiler output are host/toolchain dependent by design.
- The BoringSSL workload uses a locally built BoringSSL snapshot; the agent
  itself resolves symbols from whatever object is mapped. The exact snapshot is
  identified by device/inode in the Phase 4 evidence, not by a version string.
- Timing measurements are single-VM, laptop-class results and are sensitive to
  host state. The paired deltas are the primary result; absolute numbers are
  not a production capacity claim.
