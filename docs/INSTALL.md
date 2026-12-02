# Installation

This guide installs QFense from a clean checkout on a supported Linux node. The
exact commands used for the Phase 8 clean-checkout reproduction are recorded in
[REPRODUCIBILITY.md](REPRODUCIBILITY.md) and
[`evidence/phase8/clean-install.log`](evidence/phase8/clean-install.log).

## 1. Supported environment

Validated environment for `v1.0.0-rc1`:

| Item | Validated value |
|---|---|
| OS | Ubuntu 22.04.5 LTS |
| Kernel | 5.15.0-204-generic, BTF at `/sys/kernel/btf/vmlinux` |
| Architecture | x86_64 |
| Kubernetes | K3s v1.37.2+k3s1 (single node) |
| Docker | 29.1.3 |
| Python | 3.10.12 |
| Compiler | clang 14.0.0, gcc 11 |
| libbpf | 0.5.0 (Ubuntu 22.04 package) |
| bpftool | 5.15.224 |

Other x86_64 Linux 5.15+ distributions with BTF, libbpf ≥ 0.5 and a modern
clang should build, but are not validated. See
[COMPATIBILITY.md](COMPATIBILITY.md) for the full matrix.

## 2. Kernel and BTF checks

```bash
uname -r
test -r /sys/kernel/btf/vmlinux && echo "BTF: present"
```

The agent needs BTF to generate `vmlinux.h` and CO-RE relocations. A kernel
without `CONFIG_DEBUG_INFO_BTF` cannot build or run this agent.

Check the tracing and perf settings that affect attachment:

```bash
cat /proc/sys/kernel/perf_event_paranoid
mount | grep -E 'tracefs|debugfs'
```

On the validated host `perf_event_paranoid` prevented host uprobes without
`CAP_SYS_ADMIN`; this is why the candidate keeps that capability. See
[SECURITY.md](SECURITY.md).

## 3. Build prerequisites

Ubuntu/Debian:

```bash
sudo apt-get update
sudo apt-get install -y --no-install-recommends \
  build-essential clang llvm bpftool libbpf-dev libelf-dev zlib1g-dev \
  pkg-config git python3 python3-venv python3-pip \
  docker.io openssl libssl-dev libgnutls28-dev
```

Notes:

- `libbpf-dev` provides `libbpf.so` and the headers used by `loader.c`.
- `bpftool` generates `vmlinux.h` and `probe.skel.h`.
- `libssl-dev`/OpenSSL 3 are needed for the demonstration workload; the agent
  only needs the runtime `libcrypto.so.3` that is already present.
- BoringSSL is not packaged by Ubuntu. The BoringSSL adapter is built into the
  agent, but a BoringSSL *workload* requires a locally built BoringSSL shared
  object; see [tests/phase4/workloads/README.md](../tests/phase4/workloads/README.md).

## 4. Clean checkout

```bash
git clone https://github.com/AbdullahNadeem1804/QFense-eBPF-Agent.git
cd QFense-eBPF-Agent
git checkout v1.0.0-rc1
```

Without network access, the same commit can be cloned from a local release
archive or bundle; verify the archive checksum first.

## 5. Python environment

Do not install into the system Python. Create a fresh virtual environment:

```bash
python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install --upgrade pip
python3 -m pip install -r requirements.txt
python3 -c 'import flask, werkzeug, requests, jsonschema; print("deps ok")'
```

`requirements.txt` uses bounded ranges with security-fixed minimums:
`Flask>=3.1.3,<4`, `Werkzeug>=3.1.9,<4`, `requests>=2.31.0,<3`,
`jsonschema>=3.2.0,<5`. `pip-audit -r requirements.txt` reported no known
vulnerabilities at release time.

The regression suites also pass on the older system Python used during
development (Flask 2.0.1 / Werkzeug 2.0.2), but that environment is not
recommended for deployment.

## 6. Build the agent

```bash
make -C core-agent
ls -l core-agent/loader
core-agent/loader --list-adapters
```

Expected output:

```text
openssl
boringssl
gnutls
go
```

The Makefile generates `vmlinux.h` from the running kernel's BTF, compiles
`probe.bpf.c`, generates the skeleton with `bpftool`, and links `loader` with
`libbpf`, `libelf` and `zlib`. See [BUILD.md](BUILD.md) for reproducibility
details.

## 7. Build the container image

```bash
docker build -t qfense-core:v1.0.0-rc1 core-agent
docker run --rm --entrypoint /app/loader qfense-core:v1.0.0-rc1 --list-adapters
```

The image is `ubuntu:22.04` plus `libbpf0`, `libelf1` and `zlib1g` only. It has
no compiler, package manager metadata or shell tooling added by QFense.

## 8. Import into Kubernetes

The DaemonSet uses `imagePullPolicy: Never`, so the image must exist in the
node's containerd store. If you have root:

```bash
docker save qfense-core:v1.0.0-rc1 -o /tmp/qfense-core.tar
sudo k3s ctr -n k8s.io images import /tmp/qfense-core.tar
```

Without passwordless sudo, the validated Phase 6A/7 method uses a privileged
container to talk to the K3s containerd socket:

```bash
docker save qfense-core:v1.0.0-rc1 | \
  docker run --rm -i --privileged \
    -v /run/k3s/containerd/containerd.sock:/run/k3s/containerd/containerd.sock \
    -v /usr/local/bin/k3s:/k3s:ro ubuntu:22.04 \
    /k3s ctr -a /run/k3s/containerd/containerd.sock -n k8s.io images import -
```

Verify:

```bash
docker run --rm --privileged \
  -v /run/k3s/containerd/containerd.sock:/run/k3s/containerd/containerd.sock \
  -v /usr/local/bin/k3s:/k3s:ro ubuntu:22.04 \
  /k3s ctr -a /run/k3s/containerd/containerd.sock -n k8s.io images ls -q | grep qfense
```

## 9. Create credentials

```bash
python3 web_dashboard.py --init-token       # writes ~/.qfense/ingest.token, 0600
python3 web_dashboard.py --hash-password    # prints a Werkzeug hash
```

Export at least:

```bash
export QFENSE_INGEST_TOKEN_FILE="$HOME/.qfense/ingest.token"
export QFENSE_DASHBOARD_PASSWORD_HASH='<hash>'
```

For a local-only evaluation you may start the dashboard without a password;
loopback clients can then use it, and only loopback clients can ingest. A
non-loopback bind is refused unless both credentials are configured. See
[CONFIGURATION.md](CONFIGURATION.md).

## 10. Run

Terminal 1:

```bash
export QFENSE_INGEST_TOKEN_FILE="$HOME/.qfense/ingest.token"
export QFENSE_DASHBOARD_PASSWORD_HASH='<hash>'
python3 web_dashboard.py
```

Terminal 2:

```bash
export QFENSE_INGEST_TOKEN_FILE="$HOME/.qfense/ingest.token"
python3 bridge.py
```

Open <http://127.0.0.1:5000>. Expected: a login page, then the event table and
live stream. `/healthz` and `/readyz` are public and return JSON.

## 11. Verify the installation

```bash
./tests/phase7/run_tests.sh
tests/phase4/run_tests.sh
```

The full regression sequence is:

```bash
python3 -m unittest discover -s tests/phase0 -p 'test_*.py'
python3 -m unittest discover -s tests/phase1 -p 'test_*.py'
bash tests/phase2/run_tests.sh
bash tests/phase3/run_tests.sh
bash tests/phase4/run_tests.sh
bash tests/phase5/run_tests.sh
./tests/phase7/run_tests.sh
```

Expected: every suite reports `OK`; see
[`evidence/phase8/test-summary.txt`](evidence/phase8/test-summary.txt).

## 12. Uninstall / rollback

```bash
export KUBECONFIG="$HOME/.kube/config"
kubectl delete -f deploy/phase8/daemonset-v1.0.0-rc1.yaml
# optional: remove the local image from the K3s store
sudo k3s ctr -n k8s.io images rm docker.io/library/qfense-core:v1.0.0-rc1
```

Deleting the dashboard or bridge does not modify the node. Removing
`~/.qfense` deletes the token, signing key, spool and checkpoints; back up the
SQLite database first if the observations are needed.
