# Phase 1 Follow-up — Container-local OpenSSL, Durable Source Recovery Design, Live Reconnect Faults

**Overall status:** BOUNDED FOLLOW-UP COMPLETE. Phase 2 was not started.
**Branch:** `phase1-followup`
**Base:** `qfense-phase1-accepted` = `f0b85340e2087ae7d17c3ca4b0ab09e071983890`
**Date (UTC):** 2026-11-28
**Repository:** `/home/abdullah/QFense-eBPF-Agent`

| Gap | Status | Result |
|---|---|---|
| 1. Container-local OpenSSL library instrumentation | **POC PASS** | OpenSSL-only hostPID POC proves process/library/inode identity, independent multi-container attribution, no host duplicates, stale detach, and explicit unsupported cases. Not integrated into the DaemonSet. |
| 2. Durable source-event recovery | **DESIGN COMPLETE** | Option A (per-pod RFC3339 overlap/gap detection) vs Option B (node-local append-only spool) compared; acceptance tests documented. No transport redesign implemented. |
| 3. Live reconnect / fault injection | **PASS WITH DEFECT FIXED** | Collector downtime, `kubectl` kill, API failure, DaemonSet restart, duplicate replay and bounded spool exercised. A clean-stream exit bug was found and fixed. |

The accepted tags `qfense-phase0-complete`, `qfense-phase1-complete` and
`qfense-phase1-accepted` were not moved. No push or merge was performed.

---

## 1. Limitation being addressed

Phase 1 proved versioned events, idempotent persistence, cgroup attribution and
host-level OpenSSL instrumentation. Three gaps remained:

1. **Container-local OpenSSL library.** The deployed loader attaches to the host
   `/host/lib/x86_64-linux-gnu/libcrypto.so.3` inode. A container that maps its
   own `libcrypto.so.3` has a different inode, so the host uprobe never fires.
   Phase 1's container test bind-mounted the host library over the container
   path, so it did not prove container-local instrumentation.
2. **Durable source-event recovery.** The bridge follows
   `kubectl logs -f -l app=qfense-agent` without per-pod identity, timestamps or a
   checkpoint. It cannot distinguish source retention loss from a normal
   reconnect, and it replays the whole pod log after a restart.
3. **Live reconnect fault injection.** Reconnect and spool logic existed but had
   not been exercised against real DaemonSet restarts, `kubectl` termination,
   collector downtime, API failure and duplicate replay.

## 2. Investigation summary

### 2.1 GAP 1

The host and the container image copies of `libcrypto.so.3` have the same
SHA-256 (`7cc817ff…f02915`) but different `(st_dev, st_ino)`. Uprobes are
inode-based, so content hashing cannot substitute for library identity.

A new POC, [`core-agent/container_loader.c`](../../core-agent/container_loader.c),
scans `/proc/*/maps`, resolves the exact mapping through
`/proc/<pid>/map_files/<start>-<end>`, verifies device/inode, deduplicates by
`(dev, ino)`, excludes the host inode, and attaches the existing OpenSSL probes
to each unique container-local library. It reports unsupported cases on stderr.

Detailed evidence: [`phase1-followup/GAP1-POC.md`](phase1-followup/GAP1-POC.md).

**Final identity table**

| Object | Device | Inode | SHA-256 |
|---|---:|---:|---|
| Host `libcrypto.so.3` | 64768 | 402806 | `7cc817ff…f02915` |
| Pod 1 image copy | 107 | 575783 | `7cc817ff…f02915` |
| Pod 2 `/opt/lib` copy | 225 | 690423 | `7cc817ff…f02915` |

**GAP 1 acceptance checklist**

| Acceptance item | Evidence | Result |
|---|---|---|
| Host OpenSSL test | Host keygen produced 3 DaemonSet events (`phase1-followup/raw/gap1/host-control.txt`) | PASS |
| Separate container-local OpenSSL test | 12 POC events from 4 keygens; 0 DaemonSet events for those keygens | PASS |
| Proven library identity | `(dev, ino)` + SHA-256 table above; attach lines match maps | PASS |
| Independent multi-container attribution | cgroup `34174` → pod 1 CID `50e166…`; cgroup `34239` → pod 2 CID `f88747…`; 6 events each | PASS |
| No duplicate events | 12 events / 12 unique IDs; host inode excluded; POC host-cgroup events 0 | PASS |
| No stale attachments | Detach for both `(dev, ino)` after process exit and pod deletion | PASS |
| Explicit unsupported cases | Deleted mapping reported as `deleted_mapping` and skipped; code reports unreadable maps, inode mismatch, missing symbols and attach failure | PASS (bounded) |

**Final event proof** (4 keygens, 2 per pod):

```text
events=12 unique_event_ids=12
cgroup=34174 events=6  -> pod1 container 50e166f6ec1f...
cgroup=34239 events=6  -> pod2 container f88747a7ffa6...
complete_sequences=4 (Context Created, Keygen Started, Keygen Success)
host_cgroup_events_from_poc=0
daemonset_new_lines_container_local=0
daemonset_new_lines_host_control=3
```

Detach was observed for both libraries after the representative process exited
and after the second pod was deleted. A deleted backing file is explicitly
reported and skipped:

```text
[unsupported] pid=379787 mapped=/tmp/del/libcrypto.so.3 (deleted) deleted_mapping
```

### 2.2 GAP 2

The current bridge is at-least-once, with idempotent ingestion keyed by
`event_id`. It has no stable log offset and does not claim exactly-once. No
stable `kubectl` log offset is invented in this design: Option A uses RFC3339
timestamps only for a bounded overlap query and gap detection, never as a
durable identity.

The comparison is in
[`phase1-followup/GAP2-DESIGN.md`](phase1-followup/GAP2-DESIGN.md). The key
findings:

- `kubectl logs -f -l ...` has no per-pod identity and starts at the beginning of
  the current pod log on every bridge start.
- The fault run observed 10 pre-window events replayed from the current pod log
  at bridge startup. The dashboard deduplicated them, but they consumed bridge
  and spool work.
- The spool is bounded by event count (default 10,000), with no time or byte
  quota. The dashboard has no retention/pruning job.
- Option A (per-pod `--timestamps` + `--since-time` with a checkpoint and an
  overlap window) can add gap detection without changing the DaemonSet or
  privilege model.
- Option B (node-local append-only spool) is stronger for pod deletion and
  kubelet log rotation, but requires an agent/DaemonSet change, hostPath
  security review, disk quota/rotation, crash consistency and multi-node
  aggregation.
- Recommendation: implement Option A first; keep Option B as the target only if
  the durability requirement exceeds kubelet/source-log retention.

### 2.3 GAP 3

The live harness is
[`phase1-followup/tools/fault_harness.py`](phase1-followup/tools/fault_harness.py).
It starts a temporary dashboard/DB, a local TCP proxy, and the real bridge, then
generates unique host OpenSSL events around each interruption. It compares
producer event IDs from `kubectl logs --timestamps` with DB event IDs.

**Final metrics**

| Phase | Producer | Recovered | Missing | Recovery | Spool |
|---|---:|---:|---:|---:|---:|
| Normal | 6 | 6 | 0 | 0.000 s | 0 |
| Collector downtime | 9 | 9 | 0 | 0.402 s | 9 |
| `kubectl` kill | 6 | 6 | 0 | 0.603 s | — |
| API connectivity | 6 | 6 | 0 | 0.201 s | 6 |
| DaemonSet restart | 6 | 6 | 0 | 0.001 s | — |
| Duplicate replay | 33 replayed | 33 duplicates | 0 | — | 0 |
| Bounded spool (max 5) | 9 | 5 | 4 | — | 5 → 0 |

Totals in the measured window: `producer_events=42`, `db_rows=48`,
`db_unique_event_ids=48`, `recovered=38`, `missing=4`,
`db_duplicate_rows=0`, `spool_pending=0` after the final flush. The 4 missing
events are the intentional 5-event spool overflow; the 10 extra DB rows are
pre-window backlog replayed at bridge start. The run also recorded 21 delivery
retries and 2 stream reconnects.

**Fault scenarios exercised**

- Normal streaming with no interruption.
- Collector/dashboard process stopped, then restarted.
- `kubectl logs` child killed with SIGKILL.
- Ingest API connectivity cut through a local TCP proxy, then restored.
- DaemonSet pod replaced with `kubectl rollout restart ds/qfense-agent`.
- Duplicate replay of 33 already-ingested event IDs.
- Extended outage with a deliberately tiny 5-event spool to force overflow.

**Defect found and fixed:** the bridge treated a clean `kubectl logs` exit
(status 0) as operator shutdown. A DaemonSet rollout also exits cleanly, so the
bridge stopped following the new pod. The pre-fix run showed
`after_restart.bridge_alive=false`; post-restart events were only recovered by
the later manual replay. The fix reconnects on clean exit by default and adds
`--stop-on-clean-exit` for explicit one-shot behavior. Post-fix, the bridge
stayed alive and the post-restart phase recovered 6/6 in 0.001 s.

Detailed evidence: [`phase1-followup/GAP3-FAULTS.md`](phase1-followup/GAP3-FAULTS.md).

## 3. Architecture decisions

| Decision | Rationale |
|---|---|
| Keep the POC as a separate privileged hostPID loader | Avoid rebuilding/restarting the DaemonSet for a bounded proof; keep the production path untouched |
| Discover by `(st_dev, st_ino)`, not path or hash | Uprobes attach to inodes; the same path can resolve to different objects in different mount namespaces |
| Resolve through `/proc/<pid>/map_files` | Handles container mount namespaces and gives the exact mapped object; unlike a path lookup it does not assume the host path |
| Exclude the host inode in the POC | The deployed DaemonSet already instruments it; excluding it prevents duplicate events and isolates the proof |
| Keep the v1 event schema unchanged | The POC reuses the existing probe programs and event contract; no downstream migration is needed |
| Do not implement Go/BoringSSL/GnuTLS | Explicitly out of scope until Phase 4 |
| Do not implement GAP 2 transport redesign | Design and acceptance tests must precede a major transport change; current at-least-once/idempotent contract is retained |
| Fix only the clean-exit reconnect defect | Smallest change that makes DaemonSet restart recovery correct; no new transport, no new storage dependency |
| Never claim exactly-once | Duplicate replay and overlap are expected; `event_id` is the idempotency key |

## 4. Commands

### 4.1 Build the container-local POC

```bash
cd core-agent
make container_loader
# equivalent:
# gcc -g -Wall -O2 container_loader.c -o container_loader -lbpf -lelf -lz
```

### 4.2 GAP 1 proof

```bash
export KUBECONFIG=$HOME/.kube/config
kubectl apply -f docs/evidence/phase1-followup/manifests/qfense-local-lib.yaml \
              -f docs/evidence/phase1-followup/manifests/qfense-local-lib-2.yaml
kubectl wait --for=condition=Ready pod/qfense-local-lib pod/qfense-local-lib-2

# Long-lived representatives, then attach.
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

# Two keygens in each container, then host control and detach checks.
```

The complete script is
[`phase1-followup/tools/run-gap1-clean.sh`](phase1-followup/tools/run-gap1-clean.sh).

### 4.3 GAP 3 fault run

```bash
cd /home/abdullah/QFense-eBPF-Agent
python3 docs/evidence/phase1-followup/tools/fault_harness.py
# or the live copy used for this run:
python3 /tmp/opencode/qfense-followup/fault_harness.py
```

### 4.4 Tests

```bash
cd tests/phase0 && python3 -m unittest discover -s . -p 'test_*.py'
cd ../phase1 && python3 -m unittest discover -s . -p 'test_*.py'
```

Result:

```text
Phase 0: Ran 26 tests ... OK
Phase 1: Ran 69 tests ... OK
```

## 5. Raw outputs

| Path | Contents |
|---|---|
| `phase1-followup/raw/gap1/summary.txt` | Final attach/detach and DaemonSet line counts |
| `phase1-followup/raw/gap1/pod1-identity.txt`, `pod2-identity.txt` | Mapped library lines, device/inode, SHA-256 |
| `phase1-followup/raw/gap1/cgroup-attribution.txt` | cgroup → container ID mapping for both pods |
| `phase1-followup/raw/gap1/loader.out` | 12 POC events plus attach diagnostics |
| `phase1-followup/raw/gap1/host-control.txt` | Three host OpenSSL events from the DaemonSet |
| `phase1-followup/raw/gap1/deleted-mapping-*` | Explicit unsupported deleted-mapping case |
| `phase1-followup/raw/gap1/local-lib-before.txt` | Pre-POC proof that container-local keygen produced 0 DaemonSet events |
| `phase1-followup/raw/gap1/poc-keygen-*`, `poc-two-containers-summary.txt` | Earlier POC iterations retained for traceability |
| `phase1-followup/raw/gap3/summary.json` | Machine-readable phase metrics |
| `phase1-followup/raw/gap3/run-console-3.txt` | Final fault run console output |
| `phase1-followup/raw/gap3/run-console-prefix.txt` | Pre-fix run showing `bridge_alive=false` after DaemonSet restart |
| `phase1-followup/raw/gap3/bridge.txt` | Bridge retry, reconnect and delivery log |
| `phase1-followup/raw/gap3/dashboard.txt` | Collector HTTP log |
| `phase1-followup/raw/gap3/replay.jsonl`, `spool-limit.jsonl` | Duplicate-replay and bounded-spool inputs |

No private keys, tokens, kubeconfig contents or passwords are committed.

## 6. Changed files

| File | Change |
|---|---|
| `core-agent/container_loader.c` | New OpenSSL-only container-local library discovery/attachment POC |
| `core-agent/Makefile` | Add a `container_loader` build target |
| `bridge.py` | Reconnect on clean `kubectl` stream exit by default; add `--stop-on-clean-exit` |
| `tests/phase1/test_bridge_delivery.py` | Add clean-exit reconnect regression test; opt existing clean-exit test into the explicit flag |
| `tests/phase1/test_bridge_attribution.py` | Opt clean-exit test helpers into the explicit flag |
| `.gitignore` | Ignore the `container_loader` build artifact |
| `docs/evidence/phase1-followup/manifests/*.yaml` | Isolated container-local OpenSSL test pods |
| `docs/evidence/phase1-followup/GAP1-POC.md` | GAP 1 evidence and limitations |
| `docs/evidence/phase1-followup/GAP2-DESIGN.md` | GAP 2 Option A/B design and acceptance plan |
| `docs/evidence/phase1-followup/GAP3-FAULTS.md` | GAP 3 fault matrix and results |
| `docs/evidence/phase1-followup/tools/*` | Reproduction scripts |
| `docs/evidence/phase1-followup/raw/*` | Raw evidence outputs |
| `docs/evidence/PHASE1-FOLLOWUP.md` | This consolidated document |

## 7. Tests

- Phase 0: 26 tests, all passing.
- Phase 1: 69 tests, all passing (68 accepted + 1 new clean-exit reconnect
  regression test).
- The new test verifies that a status-0 stream exit reconnects by default.
- Existing tests were not weakened: they explicitly request the old one-shot
  behavior with `--stop-on-clean-exit`.
- The live fault harness is an integration test, not part of the unit suite.

## 8. Security

- GAP 1 used a privileged hostPID Docker container only for the POC. It is not a
  production deployment change.
- The test pods mount only `/usr/bin/openssl` from the host; the container-local
  `libcrypto.so.3` remains the container image's own file (pod 1) or a copy
  inside the pod (pod 2).
- No kubeconfig, token, private key or password is printed or committed. Test
  RSA keys were written under `/tmp/opencode` and are not in the repository.
- The fault harness used a temporary local SQLite database and dashboard. It
  did not modify production data.
- The only cluster mutation was `kubectl rollout restart ds/qfense-agent` and the
  two isolated test pods; no destructive network or cluster operations were
  performed.
- GAP 2 Option B would add hostPath access and must go through a separate
  security review before implementation.

## 9. Remaining limitations

1. The container-local loader is a POC; the deployed DaemonSet is still
   host-inode-only.
2. A process already inside the probed call when the loader first attaches can
   miss that first call. A production manager needs an attach-before-workload
   lifecycle.
3. Deleted library mappings are explicitly unsupported.
4. Only OpenSSL `libcrypto.so.3` is handled; Go TLS, BoringSSL, GnuTLS, static
   OpenSSL and arbitrary libraries are out of scope.
5. GAP 2 has no implemented checkpoint or gap detector. The current bridge
   still replays the whole pod log on restart.
6. The database has no retention/pruning policy; the spool has an event-count
   cap but no time or byte quota.
7. The fault run is single-node and does not test API-server HA, multi-node
   partitions, node reboot, or kubelet log rotation.
8. The bounded-spool test intentionally loses 4 of 9 events to prove the
   overflow path; production sizing must be validated against the expected
   outage duration and event rate.
9. The delivery contract remains at-least-once plus idempotent ingestion. No
   exactly-once guarantee is made or implied.

## 10. Status and next step

The three requested follow-up areas are complete for the bounded scope. Work is
committed on `phase1-followup` only. No push, merge, tag move, or Phase 2
implementation was performed.

Recommended next step after review: implement GAP 2 Option A as a separate,
bounded change with the acceptance tests in
`phase1-followup/GAP2-DESIGN.md`, while keeping the GAP 1 POC out of the
production DaemonSet until the Phase 2 library-manager design is approved.
