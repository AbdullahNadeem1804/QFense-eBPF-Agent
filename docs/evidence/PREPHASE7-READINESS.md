# Pre-Phase 7 readiness audit

Status: audit and bounded remediation complete on `prephase7-audit`.
Phase 7 and Phase 8 were **not** started.

Date: 2026-11-30
Repository: `/home/abdullah/QFense-eBPF-Agent`
Parent: `phase6b-evaluation` at `cc77d10`
Machine-readable measurements: `docs/evidence/prephase7/audit-data.json`

This document audits the completed phases against real scanner, loader,
benchmark, storage and Kubernetes evidence. It records what was reproduced,
what was fixed, what remains unsupported, and the exact deployment test plan
that must pass before the existing DaemonSet is replaced.

---

## 1. Scope, constraints and result

The audit covered:

1. Git history, branch/worktree state and a verified backup.
2. Phase 6A ancestry on the Phase 6B branch.
3. Real `QFense-CBOM-Scanner` output and honest correlation coverage.
4. The Phase 3 `1.00` versus Phase 6B `0.900` correlation difference.
5. OpenSSL concurrent-algorithm attribution.
6. The Go `container_go` extra-event anomaly.
7. Traceability of the event-latency dataset.
8. Sustained SSE load beyond the consumer drain rate.
9. Actual kernel, disk, inode, memory, swap, Docker/K3s and OOM state.
10. Phase 4 versus Phase 6B documentation discrepancies.
11. Whether the multi-library loader is packaged in `qfense-core:v1`.
12. A deployment test plan that does not replace the accepted image.

Result in one line: **the two critical instrumentation defects were reproduced
and fixed on the audit branch; real-scanner correlation remains unsupported
without enrichment; and the Kubernetes image still contains the old
OpenSSL-only loader, so replacing the DaemonSet is blocked pending the test
plan in section 13.**

No force-push, reset, tag deletion, branch merge, `docker system prune -a`, or
`git clean -xfd` was used. `main` was not modified.

---

## 2. Git history, branch and backup

### 2.1 State before changes

| Item | Value |
|---|---|
| Audited branch | `prephase7-audit` (created from `phase6b-evaluation`) |
| Parent commit | `cc77d10` |
| Phase 6B branch | `cc77d10`, parent `3d4a6dc` |
| `main` | `36b693d` (behind `origin/main` by 1); untouched |
| Worktree | clean before the first edit |
| Remotes | `origin` only, `git@github.com:AbdullahNadeem1804/QFense-eBPF-Agent.git` |
| Worktrees | one, `/home/abdullah/QFense-eBPF-Agent` |
| Acceptance tags | `qfense-phase0-complete`, `qfense-phase1-accepted`, `qfense-phase1-complete`, `qfense-pre-phase0` (not moved) |
| Stash | none |

### 2.2 Backup before any edit

```text
/home/abdullah/QFense-eBPF-Agent-pre-phase7-audit-20261130.bundle
5,276,661 bytes
git bundle verify: "The bundle records a complete history."
```

The bundle records every ref at `cc77d10`. It is a pre-change backup; the new
audit commits are intentionally not in it.

### 2.3 History preserved

`git fsck` reports only two harmless dangling objects (an old blob and tree).
The full history (55 commits at the start of the audit) is intact. The only
destructive action was removal of one unreachable, 341 MB loose blob **after**
the bundle verified; `.git` is now 9.4 MB. No reachable object was removed.

---

## 3. Phase 6A ancestry and evidence availability

`ee18024` (`phase6a-baseline`) **is** an ancestor of the Phase 6B branch and of
`prephase7-audit`. The same applies to `3d4a6dc` (Phase 4), `2d38f66`
(Phase 5) and `f0b8534` (`research`).

Verified on the release branch:

```text
docs/evidence/PHASE6A.md
benchmarks/phase6a/README.md
benchmarks/phase6a/analyze.py
benchmarks/phase6a/bench_bridge.py
benchmarks/phase6a/bench_workload.c
benchmarks/phase6a/collect_env.py
benchmarks/phase6a/raw/analysis.json
benchmarks/phase6a/raw/bridge/*.csv
```

No cherry-pick or merge was needed; Phase 6A documents, scripts and raw evidence
are already present on the Phase 6B lineage.

---

## 4. Real scanner fixtures and correlation coverage

### 4.1 What was scanned

The external scanner was cloned from
`https://github.com/AbdullahNadeem1804/QFense-CBOM-Scanner` at commit
`5eaf2f440c07e104c264cf6cc718c28843c0468a`
(`QFense-CBOM-Scanner.py`, SHA-256
`660d5d3526848f2df1e4686df9aa8df116231815b7701cb999c9bc1fe17135bb`).
It is a Python AST/regex scanner that emits CycloneDX properties for language,
file location, line number and a PQC label.

Regenerating `tests/phase3/fixtures/static_scanner_baseline.json` from the real
scanner produced a **byte-identical** file (SHA-256
`b6409e91651b81ee4a80ebda95e46893612d15f9ab02e44515713cc0c4a2f959`). The
fixture is therefore legitimate, reproducible scanner output, not hand-written
identity.

It contains six components but **no** library path, device/inode, pod UID,
container ID, process identity or version. Two names are scanner pseudo-labels
(`LEGACY JAVA CRYPTO`, `LEGACY GO CRYPTO`); only `RSA` and `EC` are algorithm
names. Matching on those names alone would create false identity links, which
the correlation rules deliberately refuse to do.

### 4.2 Measured correlation

| Dataset | Pairs predicted | Precision | Recall | False matches | Unresolved rate | Static coverage |
|---|---:|---:|---:|---:|---:|---:|
| Controlled enriched fixture (`static_enriched.json`) | 9 | **1.000** | **1.000** | 0 | **0.4118** | 8/13 |
| Real scanner vs `runtime_baseline.jsonl` | 0 | undefined | undefined | 0 | **1.000** | 0/6 |
| Real scanner vs `runtime_controlled.jsonl` | 0 | undefined | 0.000 | 0 | 0.950 (19/20 findings) | 0/6 |

Runtime coverage is also 0: none of the 3 baseline observations (or the 14
controlled observations) has a static component with usable identity. Precision
and recall are `null` rather than `0.0` because no honest pair exists; the
engine reports that explicitly instead of inventing a pair.

### 4.3 Unsupported scanner capabilities

- No `library_path`, `library_dev`, `library_ino`, `pod_uid`, `container_id`,
  `process_identity` or version in the CBOM.
- Only source file and line, language, PQC text and an algorithm/pseudo-name.
- No runtime object identity, so the same algorithm in two pods cannot be
  distinguished.
- The scanner has no notion of a running process or mapped library.

**Conclusion:** the real scanner output cannot support runtime correlation.
Reaching useful coverage requires the scanner (or an enrichment step) to emit
real identity/version fields. Lowering the matcher to algorithm names would
destroy precision and is not an acceptable fix. This is an honest coverage
limitation, not a correlation bug.

---

## 5. Phase 3 `1.00` versus Phase 6B `0.900`

The matcher, fixtures and ground truth are identical. Only the monitoring
window differs.

Phase 6B ran `correlation.py` without a window, so the window source is
`observed_events` and expands to the data `[500, 2000]`:

- 14 of 14 records selected; 10 predicted pairs;
- the extra pair is `static-rsa-pod-k -> obs-pod-k-outside`;
- that observation is a genuine key generation at timestamp 500, before the
  declared evaluation window, so the ground truth labels
  `static-rsa-pod-k` as `STATIC_ONLY`.

Phase 3's `tests/phase3/evaluate.py` passes an explicit `[1000, 2000]`:

- 13 of 14 records selected (`before_window = 1`); 9 predicted pairs.

The arithmetic is therefore:

```text
Phase 6B (observed window):  precision = 9 / (9 + 1) = 0.900
Phase 3  (explicit window):  precision = 9 / (9 + 0) = 1.000
recall (both):               = 9 / (9 + 0) = 1.000
```

The difference is an evaluation-policy difference, not a rule regression.
Phase 6B's number is the conservative one for an auto-expanded window; Phase
3's is correct only for the pinned window. Any cross-phase comparison must
state which window was used. `docs/evidence/PHASE6B.md` now carries this
explanation in its audit addendum.

---

## 6. OpenSSL concurrent-algorithm attribution

### 6.1 Defect

Three threads each created their own `EVP_PKEY_CTX` (RSA-1024, EC P-256,
ED25519) before a barrier, then generated keys concurrently. Before the fix,
**all 90 keygens were reported as ED25519**: the last-created context's name
won. `Context Created` was `Unknown` for RSA and EC.

Two independent causes were reproduced:

1. Algorithm state was stored per **process** (`tracked_pids`), so concurrent
   contexts overwrote each other.
2. The entry probe read the caller's name string with a nofault read before
   libcrypto had faulted the page in, so RSA/EC names could fail even in a
   single-threaded process.

### 6.2 Fix

- Key state by the **`EVP_PKEY_CTX` pointer** returned by
  `EVP_PKEY_CTX_new_from_name` (`openssl_ctx_algo`, 8,192-entry LRU).
- Save only the caller's name pointer at entry (`pending_openssl_name`, per
  thread); read the string at the return probe, after libcrypto has used it.
- Pair keygen entry/return through the per-thread `active_ctx` map, not PID.
- Emit `Context Created` from the return probe with the recovered name.

BoringSSL and GnuTLS use separate probes/maps and were not changed.

### 6.3 Result

60 iterations per algorithm, three concurrent threads:

| Thread | Events | Algorithms seen |
|---|---:|---|
| RSA thread | 121 | RSA only |
| EC thread | 121 | EC only |
| ED25519 thread | 121 | ED25519 only |

- 180 `Keygen Started` and 180 `Keygen Success` (60 RSA + 60 EC + 60 ED25519);
- 3 `Context Created` (one per algorithm);
- 0 threads with mixed algorithms.

The sequential control still reports `RSA`, `EC`, `ED25519` in order, and the
full Phase 0–5 plus Phase 4 regression suite passes (see section 14).

The bounded reproduction is committed at `benchmarks/prephase7/` with raw
counts in `benchmarks/prephase7/raw/repro.json`.

---

## 7. Go event attribution and the extra-event anomaly

### 7.1 Workload semantics

`container_go` runs a sleeping holder plus `go-bench 20` with
`QFENSE_SKIP_TLS=1`. The program performs:

- 1 initial `crypto/ecdsa.GenerateKey`;
- 20 rounds, each generating ECDSA, RSA, Ed25519, ECDH P-256 and ECDH X25519.

Expected: 1 + 20x5 = **101** events (ECDSA 21, the other four 20 each).

### 7.2 What was observed

The retained Phase 6B run observed **1013** events for 1010 expected
(`raw/trials.csv`), and three agent trials (orders 201, 208, 209) reported 102
instead of 101. The focused `raw/go_event_id_check` run reproduced the same
+1 in trial 44. The summary table's zero loss is a clamped
`max(0, expected - observed)` value; it did not mean the extra event was
accounted for.

All 102 events had the same PID, 102 unique event IDs and 102 unique
timestamps, so this was not a duplicate ID, a stale ring-buffer event or a
second process. The extra event was a second
`crypto/ecdsa.GenerateKey` entry. Disassembly of the exact benchmark binary
shows the standard Go stack-guard prologue:

```text
cmp 0x10(%r14),%rsp
jbe <slow path>
...
slow path: ... call runtime.morestack_noctxt ; jmp <function entry>
```

`runtime.morestack` replays the function entry after growing the stack, so a
uprobe at the symbol address fired twice for the initial call. The initial
ECDSA call is the one that grows the main goroutine's stack; later calls do not.

### 7.3 Fix and evidence

The Go adapter now attaches the keygen uprobe **after** a verified stack-guard
prologue (`cmp`/`jcc`, with the optional `lea disp32(%rsp),%r12` prefix). The
offset is read from the object actually being instrumented; if the pattern is
absent, the entry offset is kept and the limitation is logged. The failing
first pass branches away before the new probe, so it fires once per logical
call.

Re-measurement after the fix:

| Run | Agent trials | Observed | Anomalies |
|---|---:|---:|---:|
| Focused `container_go` | 30 | 101 every trial | 0 |
| `benchmarks/prephase7` harness | 10 | 101 every trial | 0 |
| Traceable dataset (`event_id_dataset`) | 3 | 101 every trial | 0 |
| Total | **43** | **101** | **0** |

Per-trial probe counts: ECDSA 21, RSA 20, Ed25519 20, ECDH P-256 20,
ECDH X25519 20.

No event was filtered or suppressed. The change only moves the probe offset;
the kernel still reports every execution it sees. `kernel_emitted` counters can
exceed the workload count because the Go adapter also sees unrelated host Go
processes; the benchmark uses the workload's own event count as the loss
denominator, as Phase 6B documented.

---

## 8. Event-latency dataset traceability

The historical Phase 6B dataset is preserved unchanged:

```text
benchmarks/phase6b/raw/event_latencies.csv
34,356,941 bytes, 2026-11-30 14:34, no event_id column
```

A new, full traceable dataset was generated with the current harness:

```text
benchmarks/phase6b/raw/event_id_dataset/event_latencies.csv
61,209 rows, 61,209 unique event_id values
72 trials (12 workloads x 3 paired trials), 13.2 MB
```

Columns: `trial_order, event_id, workload, library, mode, implementation,
probe, action, algo, proc, pid, library_path, container, cgroup_id,
latency_ms`. All rows have a non-empty, unique `event_id`, so every latency can
be traced back to the raw event and the agent instance. Every agent trial in
this dataset matched its expected event count (for example 600/600 OpenSSL,
101/101 `container_go`).

This is the full 12-workload matrix at 3 paired trials. It preserves the
historical original 10-pair file and proves the harness now emits a traceable
`event_id` for every event. The lower pair count is a runtime/disk budget
choice, not a harness limitation.

---

## 9. Sustained SSE load and bounded-queue behaviour

Phase 6B's note that its burst "did not exceed the consumer drain rate" was
correct; queue drops had not been exercised. A new focused test runs the real
dashboard in-process with a 32-entry per-client queue and a deliberately slow
consumer, then reconciles the counters.

Command:

```bash
python3 benchmarks/phase6b/sse_saturation.py
```

Result (`benchmarks/phase6b/raw/ingest/sse_saturation.json`):

| Metric | Value |
|---|---:|
| Produced (accepted POSTs) | 4,000 |
| Post errors | 0 |
| Producer rate | 191 events/s over 20.9 s |
| Delivered to slow consumer | 189 |
| Dropped (oldest-first) | 3,457 |
| Queued at end | 11 |
| In-flight / socket-buffered | 343 |
| Peak queue depth | 32 (the bound) |
| Dashboard RSS start -> peak | 35,380 -> 47,052 KiB |
| Reconnect: produced / delivered | 200 / 200 |
| Reconnect loss | 0 |
| Time to first event after reconnect | 16.3 ms |

Conservation holds:

```text
produced 4000 = delivered 189 + dropped 3457 + queued 11 + in_flight 343
```

Interpretation: the slow client's drain rate was far below the producer, so the
bounded queue dropped its oldest events as designed. Memory stayed bounded at
~47 MiB; it did not grow with the 4,000-event backlog. A newly connected client
recovered all 200 events published after it attached. Drops are a deliberate
back-pressure policy for a slow consumer, not event loss in the ingest/SQLite
path; the dashboard persisted the accepted events before fan-out.

The Flask development server used here is not a production capacity claim. A
production deployment needs a real WSGI server and a load test at the target
event rate.

---

## 10. Actual environment and resource reconciliation

Captured on 2026-11-30 (after the benchmark runs):

| Item | Actual |
|---|---|
| Kernel | `5.15.0-204-generic #214-Ubuntu` x86_64 |
| OS | Ubuntu 22.04.5 LTS (Jammy) |
| CPU | 12th Gen Intel Core i5-1235U, 6 logical CPUs |
| cgroup | v2 (`cgroup2fs`) |
| RAM | 2.8 GiB total, 334 MiB free, 1.4 GiB available |
| Swap | 4.0 GiB total: `/swap.img` 2 GiB (215 MiB used) + `/swapfile2` 2 GiB |
| zram | none |
| Root filesystem | ext4, 14 G total, 13 G used, **384 M available, 97% used** |
| Inodes | 883,008 total, 171,450 used (20%) |
| Docker | 29.1.3 |
| K3s | `v1.37.2+k3s1` (kubectl access denied without sudo) |
| BTF | `/sys/kernel/btf/vmlinux`, 5,291,296 bytes |
| tracefs | mounted at `/sys/kernel/tracing` |

### 10.1 Why `df` says 97% and `lsblk` says 92%

`df` excludes ext4's reserved blocks from the denominator, while `lsblk` uses
the whole filesystem. Both describe the same free space (`384 M`):

```text
df:     13G used / (13G used + 0.384G avail) = 97%
lsblk:  13G used / 14G total               = 92%
```

Neither tool invented a number; they use different denominators. The actionable
figure is **~384 MiB available**.

### 10.2 What is consuming the disk

| Consumer | Size / count |
|---|---|
| Docker images | 17 references, 29 dangling images |
| Dangling image apparent size | ~3.27 GB (sum of listed sizes; shared layers reduce the true unique space) |
| `qfense-core:v1` | 120 MB (30.4 MB unique + 89.2 MB shared base) |
| K3s data | >=271 MB readable (`/var/lib/rancher/k3s`; agent/server unreadable without sudo) |
| Git repository | 9.4 MB |
| Phase 6B original latency CSV | 34 MB |

The pressure is Docker layer churn, not Git. A targeted `docker image prune -f`
(dangling images only, never `-a`) would recover a large part of the apparent
3.27 GB; it was **not** run because the user's images are accepted history and
require approval. The 14 GB logical volume is also undersized for another
image-heavy phase.

### 10.3 OOM evidence

`/var/log/kern.log` records a global OOM on 2026-11-29 at 22:26:02 under kernel
`5.15.0-203`:

```text
metrics-server invoked oom-killer ...
Out of memory: Killed process 4252 (traefik)
total-vm:1508548kB, anon-rss:25500kB, oom_score_adj:1000
```

The host rebooted into `5.15.0-204` at 22:37. No OOM appears after that boot.
This confirms that the 2.8 GiB host was under memory pressure while K3s,
Docker, metrics-server and traefik were all active. Heavy benchmark runs and a
full K3s validation should not be scheduled concurrently on this host without
more RAM.

---

## 11. Phase 4 versus Phase 6B documentation corrections

| Document | Was | Correction |
|---|---|---|
| `PHASE4.md` environment | "Ubuntu 22.04, Linux 6.x with BTF" | `Ubuntu 22.04.5`, `Linux 5.15.0-204-generic` with BTF |
| `PHASE6B.md` correlation | "precision 0.900 ... same shape as Phase 3" | addendum explains the observed-window pair and the 9/10 vs 9/9 arithmetic |
| `PHASE6B.md` `container_go` | 1010 expected, 1013 observed, "loss 0" | addendum records the +3 and the morestack replay, now fixed |

Phase 6A's "~2.9-3.1 GB free" was true during that phase; the current 384 MB
is a later, different state and is not a contradiction. Phase 6B's "~203 MB at
93% used" was also a historical capture. The audit's actual state is 384 MB /
97%.

The Phase 6B document's own limitations section already admitted that its SSE
burst did not exercise queue drops; section 9 above closes that gap.

---

## 12. Kubernetes DaemonSet packaging audit

### 12.1 The accepted image is stale

`daemonset.yaml` deploys `qfense-core:v1` with `imagePullPolicy: Never`.

| Property | `qfense-core:v1` |
|---|---|
| Image ID / digest | `sha256:d8141e6d3634152b5e8266727c95995889a9385c3bd7ee242a8dc3814f44dd3b` |
| Created | 2026-11-28T14:29:45Z |
| Size | 30,387,764 bytes (120 MB on disk) |
| `/app/loader` SHA-256 | `fcac14531d505d41e64f84e1816984ce5108a4d393da9f50180199d1a2ad5de4` |
| `/app/loader` size | 67,536 bytes |
| Adapters compiled in | **OpenSSL only** (no `boringssl`, `gnutls`, `go`) |
| `--disable-adapter` / `--list-adapters` | absent |
| Audited host loader | SHA-256 `bfc8e5cc96d64188d149301a10cde429ebc1d6ac95f8b5f2e5924773d3f68bc6`, 976,096 bytes, four adapters |

The image loader contains the Phase 1/2 OpenSSL probes
(`EVP_PKEY_CTX_new_from_name`, `EVP_PKEY_generate`) and the host-lib path, but
none of the Phase 4 multi-library adapters. **The latest multi-library loader
is not packaged or validated as the QFense K8s DaemonSet.** Deploying the
current manifest would run the old instrumentation even though the repository
and the audited host loader support four adapters.

### 12.2 Manifest properties

| Property | Value | Assessment |
|---|---|---|
| Namespace / name | `kube-system` / `qfense-agent` | privileged system namespace, expected |
| `hostPID` | true | required for `/proc` discovery and `map_files` |
| `hostNetwork` | true | no service dependency |
| `privileged` | true | required for BPF |
| Mounts | `/sys/kernel/tracing`, `/lib/modules` (ro), `/usr/src` (ro), `/lib` -> `/host/lib` (ro) | tracefs and host-library fallback present |
| Image pull | `Never` | image must exist in K3s containerd, not only Docker |
| Resources | none | no CPU/memory request or limit |
| Probes | none | no readiness/liveness |
| Tolerations / nodeSelector | none | will not schedule on tainted nodes |
| `terminationGracePeriodSeconds` | default | loader drain not tuned |

### 12.3 Host capture, container-local and multi-container attribution

The code path is present and was validated on the host in Phase 2/4:

- host `libcrypto.so.3` via `/host/lib/...`;
- container-local libraries via `/proc/<pid>/map_files/<range>` identity checks
  (`dev`, `ino`, `mapped_name`), which needs `hostPID` + privileged;
- container identity from the cgroup regex
  `(docker|containerd|cri-containerd|cri-o)-<64 hex>`;
- Go static binaries via `/proc/<pid>/exe` and symbol resolution;
- BoringSSL/GnuTLS via `lib_substr` symbol resolution in the new loader.

These capabilities are in the host loader, **not** in the image loader, so they
cannot be claimed for the current DaemonSet.

### 12.4 Dashboard provenance

The loader reads `QFENSE_SOURCE`, `QFENSE_NODE_NAME` and `QFENSE_AGENT_INSTANCE`;
the DaemonSet supplies `kubernetes-core-agent`, `spec.nodeName` and
`metadata.uid`. The dashboard stores and returns `source`, `node` and
`agent_instance` with each event. The values are correct in the manifest and in
the loader code; they could not be observed end-to-end because K3s access
requires sudo.

### 12.5 K3s compatibility

K3s uses containerd, not the Docker daemon. `imagePullPolicy: Never` means the
image must be imported into the K3s containerd image store. This could not be
verified: `/run/k3s/containerd/containerd.sock` is root-only and there is no
passwordless sudo. The image is `amd64` and matches the node; the image already
ships `libbpf0`, `libelf1` and `zlib1g`, which match the host's libbpf 0.5.

**Do not replace the existing DaemonSet with an unverified image.**

---

## 13. Deployment test plan and exact commands

No image was rebuilt into the accepted tag and no DaemonSet was changed. The
commands below require a sudo-capable shell; `sudo -n` currently fails, so the
user must run them.

### Phase A — build a candidate image without touching `v1`

```bash
cd /home/abdullah/QFense-eBPF-Agent
make -C core-agent loader
sha256sum core-agent/loader          # expect bfc8e5cc...
docker build -t qfense-core:prephase7 core-agent
docker run --rm --entrypoint /bin/sh qfense-core:prephase7 \
  -c 'sha256sum /app/loader; ls -l /app/loader'
# The image loader must be the audited ~976 KB binary and must list four adapters.
docker run --rm --entrypoint /app/loader qfense-core:prephase7 --list-adapters
```

Expected: `openssl`, `boringssl`, `gnutls`, `go`. If the output is only the
OpenSSL path, stop; the build did not copy the audited loader.

### Phase B — import into the K3s containerd store

```bash
docker save qfense-core:prephase7 -o /tmp/qfense-core-prephase7.tar
sudo k3s ctr images import /tmp/qfense-core-prephase7.tar
sudo k3s ctr images ls | grep qfense-core
```

`qfense-core:prephase7` must appear in the K3s store, not only in Docker.

### Phase C — canary DaemonSet, no replacement

Create `qfense-agent-canary` in `kube-system` with the same pod spec but the
candidate image and a distinct label. Keep the accepted `qfense-agent` running.
A minimal patch to the existing manifest:

```bash
sudo k3s kubectl -n kube-system get ds qfense-agent -o yaml > /tmp/qfense-agent.yaml
# copy to /tmp/qfense-agent-canary.yaml, then change:
#   metadata.name: qfense-agent-canary
#   spec.selector.matchLabels.app: qfense-agent-canary
#   template.metadata.labels.app: qfense-agent-canary
#   containers[0].image: qfense-core:prephase7
#   containers[0].imagePullPolicy: Never
sudo k3s kubectl apply -f /tmp/qfense-agent-canary.yaml
sudo k3s kubectl -n kube-system rollout status ds/qfense-agent-canary
sudo k3s kubectl -n kube-system logs ds/qfense-agent-canary --tail=200
```

Both DaemonSets will attach uprobes to the same processes during the canary
window. That is acceptable for a short validation, but do not run performance
measurements while both are active; event duplication is expected.

### Phase D — validation matrix

Run each check and retain the output:

1. **Image identity**: `sudo k3s ctr images ls | grep prephase7`; loader hash
   and `--list-adapters` from Phase A.
2. **Host OpenSSL capture**: run a host `openssl genpkey` or the Phase 4
   workload; confirm `implementation=openssl`, `algo`, `library_path`,
   `event_id` and `source=kubernetes-core-agent`.
3. **Container-local OpenSSL**: `docker run` an image with its own
   `libcrypto.so.3`, generate a key, and confirm the event's `container_id`
   and in-container `library_path` (not the host path).
4. **Multi-container attribution**: run OpenSSL, BoringSSL and GnuTLS in three
   containers; confirm three distinct `container_id` values and no cross-link.
5. **BoringSSL**: run the Phase 4 `bssl-bench`; expect `implementation=boringssl`.
6. **GnuTLS**: run `gnutls_privkey_generate2`; expect `implementation=gnutls`.
7. **Go static**: run `container_go` with the candidate image; expect exactly
   101 events (21 ECDSA + 20 each of the other four), confirming the packaged
   loader includes the stack-check fix.
8. **Dashboard provenance**: `GET /api/v1/events`; confirm `source=kubernetes-core-agent`,
   a real `node`, and `agent_instance` equal to the DaemonSet pod UID.
9. **No drops**: run the Phase 6B `container_go` and `mixed_host` workloads;
   `ringbuf_drops=0` and workload event counts exact.
10. **Failure visibility**: detach an adapter or use a stripped Go binary; the
    loader must report `[unsupported]`, not silently return zero events.

Exit criteria: all ten pass, the pod is Ready, and the event counts match the
workload. Only then update the accepted DaemonSet.

### Phase E — rollback

The accepted image digest is
`sha256:d8141e6d3634152b5e8266727c95995889a9385c3bd7ee242a8dc3814f44dd3b`.
Keep the old tag/image and the original manifest:

```bash
sudo k3s kubectl -n kube-system delete ds qfense-agent-canary
sudo k3s kubectl -n kube-system rollout undo ds/qfense-agent
sudo k3s kubectl -n kube-system rollout status ds/qfense-agent
```

For the accepted DaemonSet, a failed canary is removed; the original is never
replaced. If a replacement was already applied, `rollout undo` returns the last
revision; verify the image digest with
`sudo k3s kubectl -n kube-system get ds qfense-agent -o jsonpath='{.spec.template.spec.containers[0].image}'`.

---

## 14. Residual risks, remediation backlog and verdict

### 14.1 Residual risks

| Risk | Severity | Status / next action |
|---|---|---|
| K8s image contains the old OpenSSL-only loader | **Critical** | Do not deploy; run section 13 Phase A–E |
| Real scanner has no identity/version | **High** | Enrich the scanner or add an enrichment stage; do not add algorithm-only matching |
| Root filesystem 384 MB free, 97% used | **High** | Get approval for `docker image prune -f` (dangling only) and expand the 14 GB LV; do not prune accepted images |
| 2.8 GiB RAM; prior global OOM killed traefik | **High** | Add RAM or serialize K3s + Docker + benchmark runs; keep swap |
| No passwordless sudo / K3s access | **Medium** | User must run section 13 commands |
| SSE drops under a slow consumer | **Expected** | Documented bounded drop-oldest policy; use a real WSGI server and load test in production |
| OpenSSL context map is an 8,192-entry LRU | **Low** | Bounded memory by design; eviction only loses attribution for a very long-lived context storm |
| Go stack-check heuristic is x86-64 specific | **Low** | Falls back to entry and logs; add a per-architecture pattern or a runtime feature check before non-x86 release |
| BoringSSL/GnuTLS concurrency not exercised | **Low** | They use per-thread/per-context keys; add concurrent workloads in Phase 7 |
| Traceable dataset uses 3 pairs, not the historical 10 | **Low** | The harness now emits `event_id`; a 10-pair rerun is a Phase 7 task if tighter confidence intervals are required |

### 14.2 Commits on this branch

| Commit | Content |
|---|---|
| `d0a19f1` | OpenSSL context/thread attribution fix and Go morestack double-count fix |
| (this audit commit) | readiness document, scanner/correlation evidence, traceable dataset, SSE saturation harness, PHASE4/PHASE6B corrections, reproductions |

### 14.3 Verdict

- **Instrumentation:** OpenSSL concurrency and Go replay defects are fixed and
  reproduced; 43 Go trials and 180/180 concurrent OpenSSL keygens are exact.
- **Correlation:** the engine is correct on enriched identity, but the real
  scanner cannot reach it. Real-world coverage is 0 until the scanner emits
  identity/version data. This is a scanner capability gap, not a matcher defect.
- **Packaging:** the accepted K8s image is **not** the multi-library loader.
  Deployment remains blocked pending section 13.
- **Resources:** 384 MB free and 2.8 GiB RAM are not sufficient for an
  image-heavy Phase 7 or a full K3s validation in parallel with Docker.

**Pre-Phase 7 readiness: conditionally ready on the code path, not ready for
Kubernetes deployment.** Phase 7 may begin only after the candidate image
passes the ten-point test plan, the scanner enrichment decision is made, and
the disk/RAM constraints are addressed. Phase 7 and Phase 8 were not started.
