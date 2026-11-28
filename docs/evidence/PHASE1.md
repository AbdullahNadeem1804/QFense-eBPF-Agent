# Phase 1 — Versioned Events, Idempotent Persistence and Valid CBOM

**Status:** PASS for the bounded Phase 1 scope, with the live DaemonSet explicitly
not validated because it still runs the pre-Phase-1 image.

**Code commit under test:** `ec1ced94e790e7a674f17ef9b5c3cacd9ab31e16`
**Baseline tag:** `qfense-phase0-complete` → `069d5ae91395777383ec13f2b74a30a6f3a8b5f6`
**Branch:** `research`
**Date (UTC):** 2026-11-28
**Repository:** `/home/abdullah/QFense-eBPF-Agent`

The evidence files are committed after the code commit. The evidence commit can
be read with:

```bash
git log -1 --format=%H -- docs/evidence/PHASE1.md
```

Raw evidence is retained under `docs/evidence/phase1/`.

---

## 1. Objective

Fix the Phase 0 defects that were deferred to Phase 1:

| Phase 0 defect | Phase 1 result |
|---|---|
| No versioned event schema or strict validation | `schemas/event-v1.schema.json` + `qfense_schema.py`, enforced at bridge and API |
| Duplicate `event_id` rows | Partial unique index + idempotent API response |
| No additive migration framework | `schema_migrations` with versions 1–3 |
| Bridge failures visible but not retried or durable | Backoff retries, durable on-disk outbox, kubectl stream reconnection |
| One unbounded shared SSE queue | Independent bounded per-client queues with drop-oldest policy |
| CycloneDX 1.7 output fails official schema | Vendored official 1.7 schemas, conservative exporter and validation before serving |
| `event_id` / operation correlation ambiguity | `operation_id` is a separate optional column; it is never invented |

The Phase 1 scope deliberately does **not** implement event-time cgroup capture,
PID-reuse handling, container-local library instrumentation or any later phase
work.

---

## 2. Environment

Raw file: `00-environment.txt`.

```text
date_utc=2026-11-28T15:00:31Z
repo=/home/abdullah/QFense-eBPF-Agent
branch=research
head=ec1ced94e790e7a674f17ef9b5c3cacd9ab31e16
kernel=5.15.0-203-generic
os=Ubuntu 22.04.5 LTS
python=Python 3.10.12
jsonschema=3.2.0
sqlite=3.37.2
openssl=OpenSSL 3.0.2 15 Mar 2022
clang=Ubuntu clang version 14.0.0-1ubuntu1.1
gcc=gcc (Ubuntu 11.4.0-1ubuntu1~22.04.3) 11.4.0
docker=29.1.3
kubectl=v1.37.2+k3s1
root filesystem=14G total, 12G used, 1.2G available, 91% used
```

No kubeconfig, token, key or password is printed or committed. The generated
test RSA private keys are intentionally excluded from the evidence directory.

---

## 3. Implementation

### 3.1 Event schema v1

Files:

- `schemas/event-v1.schema.json`
- `qfense_schema.py`
- `core-agent/loader.c`

The loader now emits `"schema_version":"1.0"` as the first event field. Schema
v1 is strict:

- required `schema_version`, `event_id`, `event_type`, `action`, `pid`, `proc`,
  `algo`, `timestamp_monotonic_ns`, `clock_domain`, `source`, `node` and
  `agent_instance`;
- `schema_version` must be exactly `"1.0"`;
- action must be one of the four observed actions;
- numeric ranges are bounded;
- `additionalProperties` is `false`, so an unknown field is rejected instead of
  silently accepted;
- `operation_id` is optional and separate from `event_id`.

Unversioned events from the still-running pre-Phase-1 agent are accepted as
legacy events and stored with `schema_version = "0"`. This preserves backward
compatibility without pretending that legacy events satisfy v1. A malformed
legacy field type is rejected, but missing legacy fields remain accepted because
the old loader never emitted them.

Validation is enforced twice: the bridge rejects an invalid v1 line before
sending it, and the API rejects it with HTTP 400 if it is posted directly.

### 3.2 Idempotent persistence and safe migrations

File: `web_dashboard.py`.

- A `schema_migrations` table records applied migrations.
- Migration 1 adds the existing Phase 0 provenance columns.
- Migration 2 adds `schema_version` and `operation_id`.
- Migration 3:
  - moves duplicate non-empty `event_id` rows into
    `events_dedup_archive` (they are preserved, not deleted);
  - keeps the earliest row for each `event_id` in `events`;
  - creates a partial unique index `ux_events_event_id` for non-empty
    `event_id` values.
- `save_event_to_db` uses `INSERT OR IGNORE` and returns whether a row was
  inserted.
- The API returns HTTP 200 for a duplicate with
  `{"status":"success","duplicate":true}` so a bridge can safely retry after a
  lost response.
- Only a newly inserted event is published to SSE.

Rows with no `event_id` are left untouched because they cannot be deduplicated.

### 3.3 Bridge retry, timeout, outbox and reconnect

File: `bridge.py`.

- `BridgeError` now distinguishes retryable transport/5xx/408/429 failures from
  permanent 4xx rejections.
- `deliver_with_retry` performs bounded exponential backoff.
- `DurableSpool` stores one JSON file per event, fsyncs it, and removes it only
  after delivery. The outbox survives a bridge restart and is bounded by
  `--spool-max-events` (default 10000).
- A retryable failure leaves the event in the outbox. A permanent rejection is
  moved to `failed/` so one bad event cannot block the rest.
- The bridge flushes the outbox before streaming, after a stream exits and after
  reconnect; every delivery is still subject to server-side `event_id` dedup.
- `follow_kubectl` reconnects the log stream with exponential delay after an
  unexpected exit (`--reconnect-attempts`, default 3).
- Timeouts remain configurable through `--http-timeout` and
  `--kubectl-timeout`.

### 3.4 Bounded per-client SSE fan-out

File: `web_dashboard.py`.

- `EventBus` owns a set of independent `ClientSubscription` queues.
- Each queue is bounded (`QFENSE_SSE_QUEUE_SIZE`, default 100).
- A slow client loses its oldest queued event; it cannot grow memory without
  bound or block ingestion for other clients.
- The route sends `: connected` immediately, sends `: keep-alive` comments during
  idle periods, and unsubscribes in a `finally` block on disconnect.
- Duplicate ingestions are not re-published.

### 3.5 Honest CycloneDX 1.7 CBOM

Files:

- `cbom.py`
- `schemas/cyclonedx/*` (unmodified official schemas, source recorded in their
  README)

The export is validated against the official `bom-1.7.schema.json` and its
`cryptography-defs`, `jsf` and `spdx` dependencies before the endpoint returns
it. If validation fails, the endpoint returns HTTP 500 instead of an invalid
document.

The exporter does not infer a concrete algorithm family or scheme. OpenSSL may
report generic `RSA` or `EC`; the CBOM keeps the exact observed string in a
component property and emits `primitive = "unknown"` without an
`algorithmFamily`. Exact family names that are actually observed (for example
`ML-KEM`) are preserved with their correct primitive. Key length is not
inferred.

This fixes the Phase 0 defect where `algorithmFamily: "RSA"` failed the official
enum.

---

## 4. Reproducible build

In-place build (`03-build.txt`):

```text
bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h
clang ... -c probe.bpf.c -o probe.bpf.o
bpftool gen skeleton probe.bpf.o > probe.skel.h
gcc ... loader.c -o loader -lbpf -lelf -lz
exit=0
fcac14531d505d41e64f84e1816984ce5108a4d393da9f50180199d1a2ad5de4  loader
3571a6aa132626ad6206cb574e0b2ba90508e81e8ba0eb551451057fabec3d47  probe.bpf.o
```

Clean detached worktree at `ec1ced9` (`19-clean-worktree.txt`) produced the same
loader hash and the same test results:

```text
build_exit=0
fcac14531d505d41e64f84e1816984ce5108a4d393da9f50180199d1a2ad5de4  loader
3571a6aa132626ad6206cb574e0b2ba90508e81e8ba0eb551451057fabec3d47  probe.bpf.o
Ran 26 tests ... OK
Ran 46 tests ... OK
```

The Docker image was rebuilt from the new loader (`13-docker-build.txt`):

```text
Successfully built d8141e6d3634
Successfully tagged qfense-core:v1
image_id=sha256:d8141e6d3634152b5e8266727c95995889a9385c3bd7ee242a8dc3814f44dd3b
tar=/tmp/opencode/qfense-core-v1.tar
tar_size=29M
tar_sha256=7c0b9ccf237a4a322ed88b87a20eded338445f3289cdbbbe8a884ebd970e4b0f
```

---

## 5. Test results

### 5.1 Unit and integration suites

`01-unit-tests-phase0.txt`:

```text
Ran 26 tests in 0.670s
OK
phase0_exit=0
```

`02-unit-tests-phase1.txt`:

```text
Ran 46 tests in 1.754s
OK
phase1_exit=0
```

Total: 72 tests, all passing, including the unchanged Phase 0 suite.

### 5.2 Phase 1 test matrix

| Case | Result | Evidence |
|---|---|---|
| Valid v1 event accepted | PASS | `02-unit-tests-phase1.txt` |
| Missing required field rejected | PASS | `02-unit-tests-phase1.txt` |
| Wrong type/range rejected | PASS | `02-unit-tests-phase1.txt` |
| Unknown v1 field rejected | PASS | `02-unit-tests-phase1.txt` |
| Unsupported schema version rejected | PASS | `02-unit-tests-phase1.txt` |
| Malformed JSON rejected with 400 | PASS | `02-unit-tests-phase1.txt` |
| Legacy unversioned event accepted and stored as version 0 | PASS | `02-unit-tests-phase1.txt` |
| `event_id` and `operation_id` remain separate | PASS | `02-unit-tests-phase1.txt` |
| Duplicate `event_id` inserts once and returns `duplicate:true` | PASS | `02-unit-tests-phase1.txt` |
| 8 concurrent writers create one row | PASS | `02-unit-tests-phase1.txt` |
| Phase 0 duplicate rows archived, uniqueness enforced | PASS | `02-unit-tests-phase1.txt` |
| Migration is idempotent and preserves rows without IDs | PASS | `02-unit-tests-phase1.txt` |
| Transient delivery failures retry with backoff | PASS | `02-unit-tests-phase1.txt` |
| Permanent 4xx is not retried | PASS | `02-unit-tests-phase1.txt` |
| Timeout and 5xx classified retryable | PASS | `02-unit-tests-phase1.txt` |
| Outbox survives restart and flushes | PASS | `02-unit-tests-phase1.txt` |
| Outbox is bounded; permanent rejection quarantined | PASS | `02-unit-tests-phase1.txt` |
| API downtime spools events; restart delivers them | PASS | `02-unit-tests-phase1.txt` |
| kubectl stream reconnects and resumes | PASS | `02-unit-tests-phase1.txt` |
| Multiple SSE clients each receive the event | PASS | `02-unit-tests-phase1.txt` |
| Slow SSE client is bounded and drops oldest | PASS | `02-unit-tests-phase1.txt` |
| Duplicate ingestion is not re-published to SSE | PASS | `02-unit-tests-phase1.txt` |
| Generic RSA CBOM is schema-valid without invented family | PASS | `02-unit-tests-phase1.txt` |
| Official CycloneDX 1.7 validation passes | PASS | `02-unit-tests-phase1.txt`, `07-qfense_cbom.json` |
| Phase 0 `algorithmFamily:"RSA"` defect is rejected | PASS (negative control) | `08-schema-evidence.txt` |
| Three v1 events survive loader-shaped pipeline and replay dedups | PASS | `02-unit-tests-phase1.txt` |

### 5.3 Schema evidence

`08-schema-evidence.txt`:

```text
host_events=3
host_schema_version=1.0 (...)
host_all_v1_valid=True
kubernetes_events=3
kubernetes_schema_version=1.0 (...)
kubernetes_all_v1_valid=True
negative_missing_pid=REJECTED errors=["'pid' is a required property"]
negative_unknown_field=REJECTED errors=["Additional properties are not allowed ('unexpected' was unexpected)"]
negative_wrong_version=REJECTED errors=["/schema_version: expected one of ['1.0']"]
cbom_rsa_algorithmProperties= {'primitive': 'unknown', 'cryptoFunctions': ['keygen']}
cbom_official_validation= True
cbom_negative_algorithmFamily_RSA=REJECTED
```

The vendored official schema hashes are recorded in the same file.

---

## 6. Live loader evidence

### 6.1 Host Docker positive test

A privileged Docker container ran the rebuilt loader with `--pid=host` and the
host `/lib` mounted at `/host/lib`. A host RSA-2048 key generation produced
three events (`04-loader-host-events.jsonl`):

```json
{"schema_version":"1.0","event_id":"phase1-1795876270-431898780576082-334650-0","event_type":0,"action":"Context Created","pid":334650,"proc":"openssl","cgroup_id":26464,"algo":"RSA","timestamp_monotonic_ns":431898780576082,"clock_domain":"monotonic","source":"host-docker-core-agent","node":"qfense","agent_instance":"phase1-1795876270"}
{"schema_version":"1.0","event_id":"phase1-1795876270-431898782554744-334650-1","event_type":1,"action":"Keygen Started","pid":334650,"proc":"openssl","cgroup_id":26464,"algo":"RSA","timestamp_monotonic_ns":431898782554744,"clock_domain":"monotonic","source":"host-docker-core-agent","node":"qfense","agent_instance":"phase1-1795876270"}
{"schema_version":"1.0","event_id":"phase1-1795876270-431898909808997-334650-2","event_type":2,"action":"Keygen Success","pid":334650,"proc":"openssl","cgroup_id":26464,"algo":"RSA","timestamp_monotonic_ns":431898909808997,"clock_domain":"monotonic","source":"host-docker-core-agent","node":"qfense","agent_instance":"phase1-1795876270"}
```

### 6.2 Temporary Kubernetes positive test

A temporary privileged pod in `default` ran the committed loader from a
hostPath mount with Downward API `source`, `node` and `agent_instance`. It
produced three v1 events (`05-loader-k8s-events.txt`), including:

```text
[*] Provenance: source=kubernetes-core-agent node=qfense agent_instance=93f10a34-da48-4e2a-9976-23960c906bff
```

The pod was deleted (`18-k8s-delete.txt`). This validates the new loader and
Downward API fields in Kubernetes; it is **not** a validation of the live
DaemonSet image.

---

## 7. Live pipeline evidence

`06-live-run.txt` and `docs/evidence/phase1/live/` record a real Flask instance on
`127.0.0.1:5012`, a temporary SQLite database, the bridge CLI and two SSE
clients.

### 7.1 Replay and deduplication

First replay:

```text
[*] Replay complete: {'received': 3, 'delivered': 3, ..., 'duplicates': 0, 'spool_pending': 0}
replay1_exit=0
rows 3
```

Second replay of the same three events:

```text
[*] Replay complete: {'received': 3, 'delivered': 3, ..., 'duplicates': 3, 'spool_pending': 0}
replay2_exit=0
rows 3
duplicate_ids 0
```

### 7.2 Two simultaneous SSE clients

```text
connected_clients ['client-a', 'client-b']
post_status 200 {'duplicate': False, 'event_id': 'sse-live-event-1', 'status': 'success'}
received [('client-a', {... 'event_id': 'sse-live-event-1' ...}), ('client-b', {... 'event_id': 'sse-live-event-1' ...})]
errors []
sse_two_clients=PASS
```

The client-side `requests` harness was corrected to use `chunk_size=1`; this was
a test-harness issue, not a server defect. The raw server logs show both
`GET /stream` connections.

### 7.3 API downtime and bridge restart

With the dashboard stopped, the bridge retried, spooled all three events and
exited 1:

```text
downtime_exit=1
spool_pending_after_downtime=3
[*] Replay complete: {..., 'delivery_errors': 3, 'spooled': 3, 'spool_pending': 3}
```

After restarting the dashboard, the bridge flushed the outbox before replay:

```text
[*] Spool flush before replay: {'delivered': 3, 'quarantined': 0, 'deferred': 0}
restart_flush_exit=0
spool_pending_after_flush=0
```

Final API state:

```text
rows 7
unique_ids 7
schema_versions ['1.0']
containers ['Host Process', 'UNRESOLVED']
```

`UNRESOLVED` is honest for host events replayed after the `openssl` PID exited.
No container ID was invented.

### 7.4 CBOM export

The live export contained three `Keygen Success` components because the
context/started events are not cryptographic assets. All were generic `RSA`
observations:

```text
bomFormat CycloneDX
specVersion 1.7
components 3
component qfense-algorithm-10 {'primitive': 'unknown', 'cryptoFunctions': ['keygen']}
component qfense-algorithm-7 {'primitive': 'unknown', 'cryptoFunctions': ['keygen']}
component qfense-algorithm-3 {'primitive': 'unknown', 'cryptoFunctions': ['keygen']}
official_cyclonedx_1_7_validation True
generic_rsa_family_not_inferred=PASS
```

The exact document is `07-qfense_cbom.json`.

---

## 8. Live DaemonSet status (not validated)

`09-live-daemonset-state.txt` records the actual live state at
`2026-11-28T14:57:15Z`:

```text
ds_image=qfense-core:v1
pod=qfense-agent-7wkxs
pod_image=qfense-core:v1
pod_env=            # no QFENSE_* Downward API env on the live pod
recent logs:
{"event_type":0,"action":"Context Created", ...}   # no schema_version, no event_id
```

The live DaemonSet still runs the old loader. It therefore does **not** emit
`schema_version` or `event_id`, and the bridge treats its events as legacy.
No live-cluster Phase 1 validation is claimed.

The new image tar exists at `/tmp/opencode/qfense-core-v1.tar`. Importing it
requires the operator's privileged command; this environment's non-interactive
sudo is blocked (`10-import-blocked.txt`):

```text
sudo: a password is required
import_exit=1
```

Exact operator commands to perform the remaining live validation:

```bash
# 1. Import the new image into K3s (interactive sudo; do not paste secrets).
sudo k3s ctr images import /tmp/opencode/qfense-core-v1.tar

# 2. Restart only the QFense DaemonSet and wait.
kubectl -n kube-system rollout restart ds/qfense-agent
kubectl -n kube-system rollout status ds/qfense-agent --timeout=180s

# 3. Confirm the pod and the new log contract.
kubectl -n kube-system get pods -l app=qfense-agent -o wide
POD=$(kubectl -n kube-system get pods -l app=qfense-agent -o jsonpath='{.items[0].metadata.name}')
kubectl -n kube-system logs "$POD" --tail=20
# Expected startup line includes:
# [*] Provenance: source=kubernetes-core-agent node=qfense agent_instance=<pod-uid>
# Expected event lines begin with: {"schema_version":"1.0","event_id":...
```

Do not claim live validation until step 3 shows `schema_version` and
`event_id`. The live DaemonSet manifest also lacks the `QFENSE_*` Downward API
environment that `daemonset.yaml` documents; applying that manifest is a
separate, reviewed change.

---

## 9. Security and compatibility notes

- Existing API paths and response shapes are preserved. Duplicate responses add
  `duplicate:true`; success responses add `event_id` and `duplicate:false`.
- Existing event fields are preserved in SQLite and the API.
- Legacy unversioned events remain accepted so the old live pod does not become
  invisible.
- Legacy events without `event_id` cannot be deduplicated. This is documented
  and is resolved by deploying the new loader.
- The outbox is plain JSON on local disk and is not encrypted; protect the spool
  directory with filesystem permissions appropriate to the host.
- No authentication, CSRF protection or mTLS was added in Phase 1. The
  dashboard remains a development/evaluation control plane.
- The agent remains privileged with `hostPID`; Phase 1 did not reduce
  privileges.
- No secret, kubeconfig, token, private key or password was committed. The
  temporary RSA private keys from runtime tests are excluded.

---

## 10. Rollback

The Phase 0 baseline and tag are preserved:

```bash
git rev-parse qfense-phase0-complete^{commit}
# 069d5ae91395777383ec13f2b74a30a6f3a8b5f6
```

Rollback the Phase 1 code commit:

```bash
git revert --no-edit ec1ced94e790e7a674f17ef9b5c3cacd9ab31e16
```

SQLite migrations are additive:

- no existing column is dropped;
- duplicate rows are preserved in `events_dedup_archive`;
- the unique index affects only non-empty `event_id` values;
- an older reader must tolerate the extra `schema_version` and `operation_id`
  columns.

The live DaemonSet was not modified, so no Kubernetes rollback is required for
this evidence. If the operator imports/restarts it later, the previous image
`qfense-core:v1` (old digest) should be retained for rollback until validation
completes.

---

## 11. Remaining work / next phase

| Item | Status | Phase |
|---|---|---|
| Live DaemonSet image import and rollout | Blocked on operator sudo; old image still running | Phase 1 follow-up |
| Event-time cgroup capture and PID-reuse handling | Not implemented; replay reports `UNRESOLVED` | Phase 2 |
| Container-local library instrumentation | Not implemented; Phase 0 negative control still applies | Phase 2 |
| TLS cipher-suite / protocol visibility | Not implemented | Later phase |
| Authentication, RBAC, mTLS, image signing | Not implemented | Phase 7 |
| Performance benchmark with paired trials | Preliminary only | Phase 6 |
| Disk cleanup | Not performed; root filesystem at 91% | Phase 6 prerequisite |

Phase 2 was not started.

---

## 12. Evidence index

| File | Contents |
|---|---|
| `00-environment.txt` | Environment and tool versions |
| `01-unit-tests-phase0.txt` | 26 Phase 0 tests |
| `02-unit-tests-phase1.txt` | 46 Phase 1 tests |
| `03-build.txt` | In-place reproducible build |
| `04-loader-host-events.jsonl` | Real host loader events with schema v1 |
| `05-loader-k8s-events.txt` | Temporary Kubernetes pod events with Downward API |
| `06-live-run.txt` | End-to-end live pipeline, SSE, downtime, restart, CBOM |
| `07-qfense_cbom.json` | Exported CBOM validated against official 1.7 |
| `08-schema-evidence.txt` | Positive/negative schema and CBOM validation |
| `09-live-daemonset-state.txt` | Old live image and missing provenance |
| `10-import-blocked.txt` | Non-interactive sudo failure |
| `11-image-digest.txt` | New Docker image ID |
| `12-image-tar.sha256` | New image tar hash |
| `13-docker-build.txt` | Docker rebuild log |
| `14-k8s-test-pod.yaml` | Temporary Kubernetes validation pod |
| `15-k8s-apply.txt` | Apply output |
| `16-k8s-startup.txt` | Temporary pod startup |
| `17-k8s-events.txt` | Temporary pod event output |
| `18-k8s-delete.txt` | Temporary pod cleanup |
| `19-clean-worktree.txt` | Clean detached worktree build and tests |
| `20-code-commit.txt` | Code commit output |
| `21-code-commit-sha.txt` | Code commit SHA |
| `live/` | Raw replay, SSE, downtime, restart, API and server logs |
