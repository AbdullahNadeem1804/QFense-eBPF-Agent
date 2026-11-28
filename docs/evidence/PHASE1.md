# Phase 1 — Versioned Events, Idempotent Persistence and Valid CBOM

**Status:** PASS for the bounded Phase 1 scope, including live Kubernetes
DaemonSet validation and a real container OpenSSL workload.

**Code commit under test:** `6cd51be8d75695da1bc6b70f19e90bae84941642`
(cgroup persistence commit: `cff56d3c72b0472be6f9ff41842e34bee3eb4cd4`)
**Baseline tag:** `qfense-phase1-complete` → `c25731bfa0db87facb585d8207a01771535d030b`
**Branch:** `research`
**Date (UTC):** 2026-11-28
**Repository:** `/home/abdullah/QFense-eBPF-Agent`

The evidence files are committed after the code commits. The evidence commit can
be read with:

```bash
git log -1 --format=%H -- docs/evidence/PHASE1.md
```

Raw Phase 1 evidence is retained under `docs/evidence/phase1/`. The closure run is
under `docs/evidence/phase1/live-k8s/`; the earlier `docs/evidence/phase1/live/`
directory is the host-level local pipeline run and is not the Kubernetes
container evidence.

---

## 1. Objective

Fix the Phase 0 defects that were deferred to Phase 1:

| Phase 0 defect | Phase 1 result |
|---|---|
| No versioned event schema or strict validation | `schemas/event-v1.schema.json` + `qfense_schema.py`, enforced at bridge and API |
| Duplicate `event_id` rows | Partial unique index + idempotent API response |
| No additive migration framework | `schema_migrations` with versions 1–4 |
| Bridge failures visible but not retried or durable | Backoff retries, durable on-disk outbox, kubectl stream reconnection |
| One unbounded shared SSE queue | Independent bounded per-client queues with drop-oldest policy |
| CycloneDX 1.7 output fails official schema | Vendored official 1.7 schemas, conservative exporter and validation before serving |
| `event_id` / operation correlation ambiguity | `operation_id` is a separate optional column; it is never invented |

Phase 1 now persists the event-time `cgroup_id` already emitted by the loader
and uses it for container attribution. It does **not** implement arbitrary
container-local library discovery, a log-offset checkpoint, or any later phase
work. The existing `cgroup_id` field is part of the original flat v1 contract;
the closure work fixed persistence and attribution rather than adding a new
nested schema.

---

## 2. Environment

Raw file: `00-environment.txt` (original Phase 1 run). The closure run's live
environment is in `live-k8s/00-environment.txt`.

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

Unversioned events from pre-Phase-1 agents are still accepted as legacy events
and stored with `schema_version = "0"`. This preserves backward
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
- Migration 4 adds `cgroup_id` to both `events` and `events_dedup_archive`.
  It is additive: legacy rows keep `NULL` instead of a guessed cgroup. The
  duplicate archive migration copies only columns that already exist, so it
  also works for a database that stopped at version 2.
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
- The bridge flushes the outbox before streaming, after a stream exits, after
  reconnect, and periodically while a stream is live
  (`--spool-flush-interval`, default 30 seconds). Flushes are serialized so the
  background flusher and the exit path cannot deliberately deliver the same
  spool file twice; every delivery is still subject to server-side `event_id`
  dedup.
- `follow_kubectl` reconnects the log stream with exponential delay after an
  unexpected exit (`--reconnect-attempts`, default 3). The limit is a
  *consecutive-failure* budget: a stream that exits cleanly or delivers at least
  one event resets the streak, so many healthy reconnects over the bridge's
  lifetime do not exhaust it.
- A log-offset checkpoint is not implemented. `kubectl logs -f` has no stable
  per-stream offset for a label-selected multi-pod stream, and event monotonic
  timestamps are not kubelet wall-clock times. A reconnect may therefore replay
  log lines. `event_id` dedup is the final safety net, and the live closure run
  confirms a second replay returns `duplicates: 3` with no extra rows.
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

### 3.6 Event-time container attribution

File: `bridge.py`.

- The loader captures `bpf_get_current_cgroup_id()` at event time. The bridge
  maps that ID to the matching cgroup directory under `/sys/fs/cgroup` and
  classifies the path as a container, `Host Process`, or `UNRESOLVED`.
- The mapping is cached briefly and bounded by depth. A miss returns
  `UNRESOLVED`; it never falls back to a possibly reused PID when the event
  carried a cgroup ID.
- Legacy events without `cgroup_id` retain the original `/proc/<pid>/cgroup`
  lookup.
- The live closure run proves the mapping after the generating process exited:
  `cgroup_id=31021` resolved to `bc3589e20556`. After the pod cgroup was deleted,
  the same replay preserved `cgroup_id=31021` but reported `UNRESOLVED`.
- Field-level decisions for `library`, observed symbol, `evidence`, event
  status, `pid`, `tgid`, `cgroup_id`, `container` and the remaining evidence
  fields are recorded in `docs/SCHEMA_DECISIONS.md`.

Residual limitation: cgroup IDs are mapped by cgroupfs inode, which is verified
on this node's cgroup v2 hierarchy. Inode reuse after a cgroup is deleted is not
eliminated; the short cache, exact-ID requirement and `event_id` dedup keep the
failure mode honest rather than silently attributing to a different workload.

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
loader hash and the original 26 + 46 test results. The closure run re-ran the
expanded suite at `6cd51be`; see `live-k8s/13-tests.txt` (26 + 68).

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

`13-tests.txt` (closure run at `6cd51be`):

```text
--- py_compile ---
COMPILE_OK
--- phase0 ---
Ran 26 tests in 0.463s
OK
--- phase1 ---
Ran 68 tests in 1.479s
OK
```

The final acceptance rerun is `20-final-regression.txt`; it produced the same
`COMPILE_OK`, 26 Phase 0 tests and 68 Phase 1 tests at the documentation head.
A controlled replay of the real closure events (`21-final-smoke.txt`) then
reconfirmed `cgroup_id=31021`, honest `UNRESOLVED` after cgroup deletion,
`duplicates: 3` on replay and an official-schema-valid CBOM.

Total: 94 tests, all passing. The original Phase 0 suite is unchanged at 26
tests; Phase 1 grew from 46 to 68 with cgroup migration, event-time attribution,
reconnect-streak, periodic-spool, concurrency and quarantine tests.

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
| Migration 4 adds `cgroup_id` to events and archive; legacy rows stay NULL | PASS | `13-tests.txt`, `12-legacy-migration.txt` |
| `cgroup_id` round-trips for v1 and legacy events through the read API | PASS | `13-tests.txt` |
| Duplicate `event_id` does not overwrite the first `cgroup_id` | PASS | `13-tests.txt` |
| Archive keeps `cgroup_id` when duplicate rows are moved | PASS | `13-tests.txt` |
| Event-time cgroup ID attributes a container after process exit | PASS | `13-tests.txt`, `03-bridge-attribution.txt` |
| Host, unknown, malformed, missing and deleted cgroups do not invent identity | PASS | `13-tests.txt`, `11-after-deletion.txt` |
| Reconnect budget resets after a stream that delivered events | PASS | `13-tests.txt` |
| Consecutive failed streams still exhaust the reconnect budget | PASS | `13-tests.txt` |
| Periodic spool flush runs while a stream is live | PASS | `13-tests.txt` |
| Concurrent flushers deliver each spooled event once | PASS | `13-tests.txt` |
| Unreadable spooled event is quarantined | PASS | `13-tests.txt` |
| Operator interrupt stops the bridge gracefully | PASS | `13-tests.txt` |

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

Raw evidence: `docs/evidence/phase1/live-k8s/`. This is the closure run on the
live K3s node, not the earlier host-level `phase1/live/` simulation.

Environment (`00-environment.txt`):

```text
node=qfense
node_runtime=containerd://2.3.7-k3s1
daemonset=qfense-agent
pod=qfense-agent-gtxdt
pod_image_id=sha256:ea4fe78030634f81bbd5765085d91326a59ee943be876c0ec6245c942e11af49
pod_uid=6259bdf5-ce0c-45af-8804-2af9ea1adb32
agent_instance_env=metadata.uid
source_env=kubernetes-core-agent
node_name_env=spec.nodeName
```

A temporary pod (`14-container-probe.yaml`) ran the host `openssl` binary with
the host `libcrypto.so.3` inode bind-mounted so the already-deployed loader
could observe a real container workload without rebuilding or restarting the
DaemonSet. The probe pod was deleted after the run (`15-cleanup.txt`).

### 7.1 Event-time container attribution

`01-cgroup-attribution.txt` records the probe cgroup:

```text
probe_cgroup=.../cri-containerd-bc3589e20556d26b9c73726a4ae88fbb3d55da9c464e253043cd6369c9b0b6d8.scope
probe_cgroup_inode=31021
expected_container_id_prefix=bc3589e20556
observed_event_cgroup_id=31021
```

The real loader events (`02-container-events.jsonl`) carried
`cgroup_id=31021`. The generating `openssl` process had already exited when the
bridge replayed the logs. The bridge still resolved the event-time cgroup to the
container (`03-bridge-attribution.txt`):

```text
[>] Accepted: Context Created - RSA (source=kubernetes-core-agent, container=bc3589e20556, event_id=...-358526-9)
[>] Accepted: Keygen Started - RSA (source=kubernetes-core-agent, container=bc3589e20556, event_id=...-358526-10)
[>] Accepted: Keygen Success - RSA (source=kubernetes-core-agent, container=bc3589e20556, event_id=...-358526-11)
```

This is the concrete fix for the Phase 0/early-Phase-1 limitation where the same
host `openssl` event was reported as `UNRESOLVED` after the process exited.

### 7.2 Persistence and API

`05-db-migration.txt` shows the fresh live database at migration 4:

```text
1|phase0 provenance columns
2|phase1 schema metadata columns
3|phase1 event_id uniqueness with duplicate archive
4|phase1 event-time cgroup_id persistence
3|3|3
```

The row count line is `total|distinct_event_id|non_null_cgroup_id`. Every row
returned by `GET /api/v1/events` (`04-api-events.json`) contained both the
event-time ID and the resolved container:

```text
cgroup_id=31021
container_id=bc3589e20556
schema_version=1.0
```

The pre-fix live database was also migrated on a copy
(`12-legacy-migration.txt`):

```text
rows_before 21
migrations_before [1, 2, 3]
cgroup_column_before False
migrations_after [1, 2, 3, 4]
rows_after 21
cgroup_column_after True
archive_has_cgroup True
legacy_rows_with_null_cgroup 21
rows_with_cgroup 0
```

All 21 historical rows survived and kept `cgroup_id = NULL`; no value was
invented.

### 7.3 Deduplication

A second replay of the same three events (`06-dedup-replay.txt`) returned
`duplicates: 3` and the API still contained three rows. No row count changed and
no duplicate was published to SSE.

### 7.4 SSE

A live SSE client was connected while a second real container keygen
(`X25519`, cgroup `31021`) was replayed (`07-sse.txt`, `08-sse-bridge.txt`). Each
event frame carried the event-time ID and the resolved container:

```text
data: {"pid": 358731, "cgroup_id": 31021, ..., "action": "Context Created", "container": "bc3589e20556", ...}
data: {"pid": 358731, "cgroup_id": 31021, ..., "action": "Keygen Started", "container": "bc3589e20556", ...}
data: {"pid": 358731, "cgroup_id": 31021, ..., "action": "Keygen Success", "container": "bc3589e20556", ...}
```

### 7.5 API downtime and spool recovery

With the dashboard stopped, the bridge spooled all three real events and exited
1 (`09-spool-downtime.txt`):

```text
[*] Replay complete: {..., 'delivery_errors': 3, 'spooled': 3, 'spool_pending': 3}
```

After restarting the dashboard, the bridge flushed the outbox before replay and
then deduplicated the replay (`10-spool-recovery.txt`):

```text
[*] Spool flush before replay: {'delivered': 3, 'quarantined': 0, 'deferred': 0}
[*] Replay complete: {..., 'duplicates': 3, 'spool_pending': 0}
```

Final API state: 9 rows, all with `cgroup_id=31021` and
`container_id=bc3589e20556`.

### 7.6 Deletion safety

After the probe pod was deleted, `find_cgroup_path(31021)` returned `None` and
the resolver returned `UNRESOLVED` (`11-after-deletion.txt`). A fresh-database
replay of the same real events preserved `cgroup_id=31021` but stored
`container_id=UNRESOLVED`:

```text
rows 3
cgroup_ids [31021]
containers ['UNRESOLVED']
```

The bridge did not fall back to the now-reusable PID and did not invent a
container identity.

### 7.7 CBOM export

The live database produced three `Keygen Success` components
(`16-cbom.json`, `17-cbom-summary.txt`). The `/export-cbom` endpoint was also
exercised against that database (`18-cbom-endpoint.json`). All validated against
the official CycloneDX 1.7 schema, and all carried the resolved container:

```text
bomFormat CycloneDX
specVersion 1.7
components 3
component process-358847-cgroup-bc3589e20556
component process-358731-cgroup-bc3589e20556
component process-358526-cgroup-bc3589e20556
official_cyclonedx_1_7_validation True
```

The earlier host-level run remains in `phase1/live/` and `06-live-run.txt`; its
`UNRESOLVED` result is retained as historical evidence, not as the closure
result.

---

## 8. Live DaemonSet status (validated)

The live DaemonSet is running the Phase 1 loader with the Downward API
provenance environment. State captured during the closure run
(`00-environment.txt`, `15-cleanup.txt`):

```text
daemonset=qfense-agent
daemonset_image=qfense-core:v1
pod=qfense-agent-gtxdt
pod_image_id=sha256:ea4fe78030634f81bbd5765085d91326a59ee943be876c0ec6245c942e11af49
pod_phase=Running
QFENSE_SOURCE=kubernetes-core-agent
QFENSE_NODE_NAME=spec.nodeName
QFENSE_AGENT_INSTANCE=metadata.uid
```

Live startup logs:

```text
[*] Provenance: source=kubernetes-core-agent node=qfense agent_instance=6259bdf5-ce0c-45af-8804-2af9ea1adb32
[*] Event clock domain: monotonic (bpf_ktime_get_ns, nanoseconds since boot)
[*] Found EVP_PKEY_CTX_new_from_name at offset: 0x1a8370
[*] Found EVP_PKEY_generate at offset: 0x1a9740
[*] eBPF uprobes manually attached successfully using offsets!
QFense CO-RE Agent running. Press Ctrl+C to exit.
```

Live events from the container probe carried `schema_version`, `event_id`,
`cgroup_id`, clock domain and provenance (`02-container-events.jsonl`).
`09-live-daemonset-state.txt` and `10-import-blocked.txt` are retained as
historical artifacts from the earlier attempted rollout; they are superseded by
the observed state above and do not describe the current DaemonSet.

No DaemonSet manifest change was made during this closure run. The probe pod was
the only Kubernetes object created, and it was deleted (`15-cleanup.txt`).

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

The Phase 1 completion tag and Phase 0 baseline are preserved and were not
moved:

```bash
git rev-parse qfense-phase1-complete^{commit}
# c25731bfa0db87facb585d8207a01771535d030b
git rev-parse qfense-phase0-complete^{commit}
# 069d5ae91395777383ec13f2b74a30a6f3a8b5f6
```

Roll back the closure commits (newest first):

```bash
git revert --no-edit 6cd51be8d75695da1bc6b70f19e90bae84941642
git revert --no-edit cff56d3c72b0472be6f9ff41842e34bee3eb4cd4
```

SQLite migrations are additive:

- no existing column is dropped and no table is recreated;
- migration 4 adds `cgroup_id` to `events` and `events_dedup_archive`; legacy
  rows keep `NULL`;
- duplicate rows are preserved in `events_dedup_archive`;
- the unique index affects only non-empty `event_id` values;
- an older reader must tolerate the extra `schema_version`, `operation_id` and
  `cgroup_id` columns.

The DaemonSet manifest and image were not changed during this closure run, so no
Kubernetes rollback is required for the closure commits. The observed image
digest is retained in `00-environment.txt` for audit. Rolling back the deployed
agent image is a separate, reviewed operation; do not move or delete existing
tags.

---

## 11. Remaining work / next phase

| Item | Status | Phase |
|---|---|---|
| Live DaemonSet image and provenance validation | PASS; observed running Phase 1 image with Downward API env | Phase 1 |
| Event-time `cgroup_id` persistence | PASS; migration 4, API, archive and 21-row legacy migration validated | Phase 1 |
| Event-time container attribution after process exit | PASS; live container workload attributed to `bc3589e20556` | Phase 1 |
| Safe behaviour when the cgroup is gone | PASS; `cgroup_id` retained, `container=UNRESOLVED`, no PID fallback | Phase 1 |
| Reconnect budget reset after a successful stream | PASS; regression tests added | Phase 1 |
| Periodic spool flushing while streaming | PASS; background flusher, serialized flushes and graceful stop tested | Phase 1 |
| Log-offset checkpoint | Not implemented. No stable multi-pod offset; `event_id` dedup is the final safety net | Phase 2 candidate |
| Container-local library discovery | Not implemented. The live container test bound the host libcrypto inode; arbitrary container copies still need `openat` tracking | Phase 2 |
| TLS cipher-suite / protocol visibility | Not implemented | Later phase |
| Authentication, RBAC, mTLS, image signing | Not implemented | Phase 7 |
| Performance benchmark with paired trials | Preliminary only | Phase 6 |
| Disk cleanup | Not performed; root filesystem remains around 91% used | Phase 6 prerequisite |

Phase 2 was not started.

---

## 12. Evidence index

Phase 1 original evidence (`docs/evidence/phase1/`):

| File | Contents |
|---|---|
| `00-environment.txt` | Original environment and tool versions |
| `01-unit-tests-phase0.txt` | 26 Phase 0 tests |
| `02-unit-tests-phase1.txt` | 46 Phase 1 tests at the original completion tag |
| `03-build.txt` | In-place reproducible build |
| `04-loader-host-events.jsonl` | Real host loader events with schema v1 |
| `05-loader-k8s-events.txt` | Temporary Kubernetes pod events with Downward API |
| `06-live-run.txt` | Host-level end-to-end pipeline, SSE, downtime, restart, CBOM |
| `07-qfense_cbom.json` | Exported CBOM validated against official 1.7 |
| `08-schema-evidence.txt` | Positive/negative schema and CBOM validation |
| `09-live-daemonset-state.txt` | Historical pre-rollout state (superseded) |
| `10-import-blocked.txt` | Historical non-interactive sudo failure (superseded) |
| `11-image-digest.txt` | Image ID |
| `12-image-tar.sha256` | Image tar hash |
| `13-docker-build.txt` | Docker rebuild log |
| `14-k8s-test-pod.yaml` | Temporary Kubernetes validation pod |
| `15-k8s-apply.txt` | Apply output |
| `16-k8s-startup.txt` | Temporary pod startup |
| `17-k8s-events.txt` | Temporary pod event output |
| `18-k8s-delete.txt` | Temporary pod cleanup |
| `19-clean-worktree.txt` | Clean detached worktree build and tests |
| `20-code-commit.txt` | Original code commit output |
| `21-code-commit-sha.txt` | Original code commit SHA |
| `live/` | Host-level replay, SSE, downtime, restart, API and server logs |

Closure live Kubernetes evidence (`docs/evidence/phase1/live-k8s/`):

| File | Contents |
|---|---|
| `00-environment.txt` | Live node, DaemonSet, pod, image digest and provenance env |
| `01-cgroup-attribution.txt` | Probe cgroup path, inode and expected container prefix |
| `02-container-events.jsonl` | Real loader events from the container workload |
| `03-bridge-attribution.txt` | Bridge resolving the event-time cgroup to `bc3589e20556` |
| `04-api-events.json` | `GET /api/v1/events` with `cgroup_id` and `container_id` |
| `05-db-migration.txt` | Migrations 1–4, columns and row counts |
| `06-dedup-replay.txt` | Second replay with `duplicates: 3` and unchanged rows |
| `07-sse.txt` | Live SSE frames with `cgroup_id` and container |
| `08-sse-bridge.txt` | Bridge replay that produced the SSE frames |
| `09-spool-downtime.txt` | Dashboard-down spooling of three real events |
| `10-spool-recovery.txt` | Spool flush and deduplicated replay after restart |
| `11-after-deletion.txt` | Cgroup gone: `UNRESOLVED`, no PID fallback |
| `12-legacy-migration.txt` | 21-row pre-fix database migrated to version 4 |
| `13-tests.txt` | `py_compile` and 26 + 68 test results |
| `14-container-probe.yaml` | Probe pod manifest |
| `15-cleanup.txt` | Probe pod deleted; DaemonSet remains healthy |
| `16-cbom.json` | Live CBOM from the closure database |
| `17-cbom-summary.txt` | CBOM official 1.7 validation and component names |
| `18-cbom-endpoint.json` | `/export-cbom` response from the closure database, revalidated |
| `19-clean-worktree.txt` | Clean detached worktree at the code commit: compile and 26 + 68 tests |
| `20-final-regression.txt` | Final `py_compile` and 26 + 68 test run before acceptance |
| `21-final-smoke.txt` | Controlled replay of the real closure events: cgroup persistence, honest `UNRESOLVED`, dedup and CBOM |

Supporting decision record: `docs/SCHEMA_DECISIONS.md`.
