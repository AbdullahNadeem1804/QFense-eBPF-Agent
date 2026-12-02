# GAP 1 — Container-local OpenSSL library instrumentation (POC)

**Status:** POC PASS for the bounded OpenSSL-only scope.
**Integration status:** NOT IMPLEMENTED. The POC is a separate privileged
hostPID loader; the deployed DaemonSet still attaches only to the host
`libcrypto.so.3` inode.
**Scope:** OpenSSL `libcrypto.so.3` only. Go TLS, BoringSSL, GnuTLS, static
linking and arbitrary library discovery are Phase 4 or later.

## 1. Limitation being closed

Phase 1 attached uprobes to the host path
`/host/lib/x86_64-linux-gnu/libcrypto.so.3` with `pid=-1`. That path resolves to
the host library inode. A container that runs the host `openssl` binary but maps
its **own** `libcrypto.so.3` is a different inode, so the host uprobe never
fires.

The earlier proof is retained in
[`raw/gap1/local-lib-before.txt`](raw/gap1/local-lib-before.txt): a container-local
RSA-8192 keygen produced `daemonset_new_lines=0` while the same workload through
the host library produced three events. The container mapping showed a
different inode from the host library even though the SHA-256 was identical.

## 2. POC design

Source: [`core-agent/container_loader.c`](../../../core-agent/container_loader.c)

1. Scan `/proc/*/maps` for `libcrypto.so.3`.
2. For each mapping, resolve the exact backing file through
   `/proc/<pid>/map_files/<start>-<end>`.
3. Verify `stat()` device and inode against the device/inode recorded in the
   process map. Reject a mismatch instead of attaching to the wrong object.
4. Deduplicate by `(st_dev, st_ino)`. Attach one uprobe set per unique library
   object, not per process.
5. Exclude the host library inode explicitly
   (`--exclude-dev-ino 64768:402806`) because the deployed DaemonSet already
   instruments it. This keeps the POC from producing duplicate events.
6. Attach the existing three OpenSSL probes (`EVP_PKEY_CTX_new_from_name` entry,
   `EVP_PKEY_generate` entry, `EVP_PKEY_generate` return) with
   `/proc/<pid>/map_files/...` as the binary path and `pid=-1`.
7. On each scan, detach links for libraries that have not been seen for the
   grace period. Report unsupported cases on stderr instead of silently
   attaching.

The emitted event schema is unchanged (`schema_version` 1.0, same actions). The
POC is deliberately not a production manager: it does not integrate with the
DaemonSet, does not persist state, and does not implement a recovery policy.

## 3. Identity proof

Final clean run: [`raw/gap1/pod1-identity.txt`](raw/gap1/pod1-identity.txt),
[`raw/gap1/pod2-identity.txt`](raw/gap1/pod2-identity.txt),
[`raw/gap1/summary.txt`](raw/gap1/summary.txt).

| Object | Device | Inode | SHA-256 | Notes |
|---|---:|---:|---|---|
| Host `/lib/x86_64-linux-gnu/libcrypto.so.3` | 64768 | 402806 | `7cc817ff…f02915` | Instrumented by the DaemonSet; excluded from the POC |
| Pod 1 image `/usr/lib/x86_64-linux-gnu/libcrypto.so.3` | 107 | 575783 | `7cc817ff…f02915` | Container-local inode; mapped by `openssl`; POC attaches |
| Pod 2 copy `/opt/lib/libcrypto.so.3` | 225 | 690423 | `7cc817ff…f02915` | Second independent container-local inode; POC attaches |

The identical SHA-256 but different `(device, inode)` is the important result:
uprobes are inode-based, and a content hash is not a library identity for
instrumentation.

Attach diagnostics from the POC:

```text
[attach] dev=107 ino=575783 pid=377252 map_path=/proc/377252/map_files/7fbaf86c0000-7fbaf8772000 mapped=/usr/lib/x86_64-linux-gnu/libcrypto.so.3
[attach] dev=225 ino=690423 pid=377287 map_path=/proc/377287/map_files/7f7c46f03000-7f7c46fb5000 mapped=/opt/lib/libcrypto.so.3
```

The process map lines show the same device/inode:

```text
7fbaf86c0000-7fbaf8772000 r--p 00000000 00:6b 575783 /usr/lib/x86_64-linux-gnu/libcrypto.so.3
7f7c46f03000-7f7c46fb5000 r--p 00000000 00:e1 690423 /opt/lib/libcrypto.so.3
```

`00:6b` is device 107 and `00:e1` is device 225 in the kernel map format.

## 4. Event proof and independent attribution

The measured workload was two RSA-2048 keygens in each pod, run concurrently
after the loader had attached to the long-lived representative process in each
container. Raw events:
[`raw/gap1/loader.out`](raw/gap1/loader.out).

| Metric | Result |
|---|---:|
| Keygens executed | 4 (2 per pod) |
| Events emitted | 12 |
| Unique `event_id` values | 12 |
| Events per cgroup | 6 + 6 |
| Complete 3-event sequences | 4 (`Context Created`, `Keygen Started`, `Keygen Success`) |
| Host cgroup (`26464`) events from POC | 0 |
| DaemonSet new lines during container-local keygens | 0 |
| DaemonSet new lines during host control keygen | 3 |

Cgroup-to-container mapping captured while both containers were alive
([`raw/gap1/cgroup-attribution.txt`](raw/gap1/cgroup-attribution.txt)):

```text
pod1_cid 50e166f6ec1fe43ed8058329a49a77f0afa7a4b9e5e4952cfea878c579218e5f
pod2_cid f88747a7ffa691d72d0b169457720063e919ae26ad5ffef80044d32c6e3c97cc
cgroup=34174 events=6 ... cri-containerd-50e166f6ec1f...scope container=50e166f6ec1f
cgroup=34239 events=6 ... cri-containerd-f88747a7ffa6...scope container=f88747a7ffa6
```

This is independent attribution: the same library content in two containers
produced two separate cgroup/container event sets, with no host attribution.

The host control keygen produced exactly three host events in the DaemonSet
([`raw/gap1/host-control.txt`](raw/gap1/host-control.txt)). The POC produced no
host-cgroup events, so host events and container-local events are not duplicated
in this POC setup.

## 5. Lifecycle and stale-attachment proof

After the measured events:

- Pod 1's `openssl speed` process was killed. The loader emitted a detach for
  `dev=107 ino=575783`.
- Pod 2 was deleted. The loader emitted a detach for `dev=225 ino=690423`.

Raw detach lines are in [`raw/gap1/summary.txt`](raw/gap1/summary.txt). The
grace period was 8 seconds and the scan interval was 500 ms. No attachment
remained after both mappings disappeared.

## 6. Explicit unsupported case

A deleted backing file was tested by copying `libcrypto.so.3`, starting
`openssl speed` against the copy, deleting the copy, and confirming the process
map changed to `(deleted)`. The loader reported and skipped it:

```text
[unsupported] pid=379787 mapped=/tmp/del/libcrypto.so.3 (deleted) deleted_mapping
```

Raw files:
[`raw/gap1/deleted-mapping-prep.txt`](raw/gap1/deleted-mapping-prep.txt),
[`raw/gap1/deleted-mapping-loader.out`](raw/gap1/deleted-mapping-loader.out).

The loader also reports these unsupported cases explicitly in code:

- `map_files_unreadable`: permission or namespace failure.
- `inode_mismatch`: map device/inode does not match the resolved file.
- `missing_symbols`: the required OpenSSL symbols are absent.
- `attach ... failed`: libbpf refused the attachment.
- attachment table full (64 unique library objects in the POC).

## 7. Reproduction commands

See [`tools/run-gap1-clean.sh`](tools/run-gap1-clean.sh). The essential steps
were:

```bash
export KUBECONFIG=$HOME/.kube/config
kubectl apply -f docs/evidence/phase1-followup/manifests/qfense-local-lib.yaml \
              -f docs/evidence/phase1-followup/manifests/qfense-local-lib-2.yaml
kubectl wait --for=condition=Ready pod/qfense-local-lib pod/qfense-local-lib-2

# Start a long-lived representative in each container, then attach.
kubectl exec qfense-local-lib -- sh -c \
  'setsid /usr/local/bin/openssl speed -seconds 600 rsa2048 >/tmp/speed.out 2>&1 </dev/null &'
kubectl exec qfense-local-lib-2 -- sh -c \
  'setsid env LD_LIBRARY_PATH=/opt/lib /usr/local/bin/openssl speed -seconds 600 rsa2048 >/tmp/speed.out 2>&1 </dev/null &'

docker run --rm --privileged --pid=host \
  -e QFENSE_SOURCE=container-local-poc -e QFENSE_NODE_NAME=qfense \
  -e QFENSE_AGENT_INSTANCE=clib-gap1-clean \
  -v /sys/kernel/tracing:/sys/kernel/tracing -v /lib/modules:/lib/modules:ro \
  -v "$PWD/core-agent:/app:ro" qfense-core:v1 /app/container_loader \
  --scan-interval-ms 500 --grace-seconds 8 --exclude-dev-ino 64768:402806
```

Build command:

```bash
cd core-agent
make container_loader
# equivalent:
# gcc -g -Wall -O2 container_loader.c -o container_loader -lbpf -lelf -lz
```

## 8. Remaining limitations

- The POC is not integrated into `daemonset.yaml`; the deployed agent remains
  host-inode-only.
- A library first mapped by a process that is already inside the probed call can
  miss that first call because attach happens after the scan. The clean run
  used a long-lived representative process to avoid this race.
- The POC excludes the host inode to avoid duplicate events. A production
  manager must coordinate with the DaemonSet's host attachment, not run two
  independent event sources for the same inode.
- Deleted mappings are deliberately unsupported because the symbol table cannot
  be reopened reliably from `/proc/<pid>/map_files` after unlink.
- Only OpenSSL `libcrypto.so.3` is handled. No Go TLS, BoringSSL, GnuTLS, static
  OpenSSL, or arbitrary library discovery.
- The POC has a fixed 64-attachment table and no persistence across restarts.
- `map_files` visibility depends on privileges and mount namespace; the POC
  requires a privileged hostPID process.
- No cgroup/container-ID field was added to the event; attribution uses the
  existing event-time `cgroup_id` and the dashboard/bridge resolver.
- No exactly-once claim is made. The event ID remains the idempotency key.
