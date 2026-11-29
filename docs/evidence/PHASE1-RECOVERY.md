# Phase 1 GAP 2 — Best-effort Kubernetes log replay and recovery

**Status:** IMPLEMENTED, TESTED ON LIVE K3s, AWAITING REVIEW.
**Branch:** `phase1-gap2-recovery`
**Base:** `phase1-followup` = `1fa3efe0b18607dda628d98a502e2859357cc0d6`
**Accepted tags:** not moved (`qfense-pre-phase0`→`b759273`, `qfense-phase0-complete`→`069d5ae`, `qfense-phase1-complete`→`c25731b`, `qfense-phase1-accepted`→`f0b8534`)
**Date (UTC):** 2026-11-29
**Repository:** `/home/abdullah/QFense-eBPF-Agent`

This document is the required evidence for GAP 2 Option A: per-pod,
per-container `kubectl logs` checkpoints with RFC3339 replay windows and
explicit unrecoverable-gap reporting. It is a bounded increment; the
DaemonSet, event schema and Phase 0/1 contracts are unchanged.

---

## 1. Result summary

| Requirement | Result |
|---|---|
| Per-pod and per-container identity | `pod_uid + container_name + container_id`; restart count recorded; multiple DaemonSet pods run independent workers |
| Kubelet timestamp checkpoints | Persisted atomically beside the spool; `--since-time` only receives validated RFC3339 |
| BPF monotonic vs wall clock | Never compared. Producer `timestamp_monotonic_ns` is stored but not used for replay; kubelet RFC3339 is used only for replay/gap windows |
| Deduplication | Existing `event_id` remains the idempotency key; no schema change |
| Received / replayed / duplicated / lost / unrecoverable | Separate counters and a JSONL gap ledger |
| Previous-container logs | `--previous` drain on container replacement, with retry and explicit gap when unavailable |
| Rotation/retention | Gap recorded when the first available line is later than `checkpoint + overlap` |
| Pod deletion | Bounded final drain; explicit `pod_deleted_before_replay` gap when logs are gone |
| Spool/quarantine/retry behavior | Preserved; shared `DurableSpool`, one `SpoolFlusher` in the manager |
| Live K3s result | 45/45 harness-produced events in DB, 0 duplicate rows, 0 producer IDs missing |
| Phase 0 tests | 26 pass |
| Phase 1 tests | 95 pass (69 pre-existing + 26 recovery) |
| `producer_instance_id` / `producer_sequence` | Not added. Kubelet timestamps + checkpoints + `event_id` are sufficient for replay; the residual intra-log limitation is documented in §8 |

No push, merge, tag move or `main` modification was performed.

---

## 2. Contract and scope

The delivery contract is **at-least-once from source logs to the collector,
plus idempotent ingestion keyed by `event_id`**. It is not exactly-once.

The implementation deliberately does **not**:

- add a node-local append-only spool (Option B),
- change `event-v1.schema.json` or `event_id` semantics,
- change the DaemonSet, host mounts or privilege model,
- claim that a reported gap was recovered,
- use a BPF monotonic timestamp as a log cursor.

The legacy single label-selected stream is retained behind
`--legacy-label-stream` only so older behavior and tests remain available. The
default `main()` path is `PodStreamManager`.

---

## 3. Implementation

### 3.1 Discovery

`list_agent_pods()` runs `kubectl get pods -n <ns> -l <selector> -o json` and
extracts, per pod:

- `metadata.name`, `metadata.uid`, `metadata.namespace`, `spec.nodeName`;
- each `containerStatuses[]` entry with a concrete `containerID`
  (`containerd://` is stripped), `name`, `restartCount` and `state`.

Containers without a concrete container ID are skipped until a later pass; the
bridge never invents a log identity for a waiting container. Containers are
sorted by name for deterministic iteration.

`PodStreamManager` runs one `PodLogWorker` thread per
`(pod_uid, container_name, container_id)`. A discovery pass also:

- starts workers for new keys,
- stops workers whose key disappeared (`pod_deleted` when the pod UID is gone,
  otherwise `container_replaced`),
- joins stopped workers before starting replacements, so the old final drain
  cannot race the new `--previous` replay,
- periodically forces dirty checkpoints to disk.

### 3.2 Checkpoint identity and record

Key: `sha256(pod_uid + "\0" + container_name + "\0" + container_identity)`.
`container_identity` is the normalized container ID (falling back to
`restart-<n>` when an ID is unavailable). This handles multiple DaemonSet pods,
container restarts and pod recreation without cross-attribution.

A checkpoint record contains:

```json
{
  "checkpoint_version": 1,
  "key": "…",
  "pod_uid": "…",
  "pod_name": "qfense-agent-…",
  "namespace": "kube-system",
  "node": "qfense",
  "container_name": "qfense-agent",
  "container_id": "…",
  "container_restart_count": 1,
  "last_kube_timestamp": "2026-11-29T14:29:50.103938Z",
  "last_event_id": "…",
  "last_event_timestamp_monotonic_ns": 123456789,
  "created_at": "…",
  "updated_at": "…",
  "closed": true,
  "closed_at": "…",
  "closed_reason": "pod_deleted",
  "tail_recovered": false,
  "previous_logs_recovered": true
}
```

Checkpoints are written atomically (temporary file + `os.replace`) under
`--checkpoint-dir` (default `~/.qfense/bridge-checkpoints`). Persistence is
rate-limited by `--checkpoint-persist-interval` (default 1 s), and forced at
shutdown and during discovery, so an idle follow stream does not leave a stale
on-disk cursor. On worker start, a previously closed/recovered checkpoint is
reopened (`tail_recovered=false`, `closed=false`) so a later restart still
attempts the previous-container path.

The in-memory checkpoint is advanced **after** a line is yielded to the
consumer. A crash between delivery and persist therefore replays more lines, but
never skips one.

### 3.3 RFC3339 handling

`parse_rfc3339_timestamp()` accepts `Z`, `z` and numeric offsets, accepts
1–9 fractional digits and truncates to microseconds (never rounds up), and
returns an aware UTC `datetime` or `None`. `format_rfc3339_timestamp()` emits
`YYYY-MM-DDTHH:MM:SS[.ffffff]Z`. Python 3.10's `datetime.fromisoformat()` does
not accept a trailing `Z`, hence the explicit parser.

`build_pod_log_command()` refuses a naive or non-datetime `since` value and
only then emits `--since-time=<RFC3339>`. If the stored checkpoint is not valid
RFC3339, the bridge records `invalid_checkpoint_timestamp` (non-unrecoverable)
and performs a full replay instead of passing garbage to `kubectl`.

Kubelet RFC3339 timestamps are used only for replay windows, checkpoints and
gap detection. They are never compared with, or substituted for, the producer's
`clock_domain=monotonic` timestamps.

### 3.4 Normal streaming and replay

Each worker runs:

```text
kubectl logs -n <ns> <pod> -c <container> --timestamps=true [--since-time=…] -f
```

`KubectlTimestampedStream` splits `"<RFC3339> <json>"` lines, counts
`malformed_timestamps`/`untimestamped_lines`, yields the JSON payload, and
advances the checkpoint only when the timestamp is valid.

On reconnect the worker computes
`since = last_kube_timestamp - overlap` (default overlap 10 s), uses
`--since-time` only for that replay, and counts:

- `replayed`: lines read during a replay stream (including duplicates);
- `duplicates`: duplicate responses from the collector;
- `received`/`delivered`: all consumed/delivered events;
- `lost`: events dropped because the durable spool was full;
- `unrecoverable_gaps`: aggregate count from the ledger.

The overlap makes a crash between read and persist a replay, not a gap.
Duplicates are removed by the existing API unique index/`INSERT OR IGNORE`.

### 3.5 Retention, rotation and gap records

After a replay stream ends, if the first available line is later than
`checkpoint + overlap`, the worker writes:

```json
{
  "kind": "source_log_gap",
  "pod_uid": "…",
  "pod_name": "…",
  "namespace": "kube-system",
  "node": "…",
  "container_name": "…",
  "container_id": "…",
  "from_timestamp": "2026-11-29T10:00:03Z",
  "to_timestamp": "2026-11-29T10:00:30Z",
  "overlap_seconds": 10.0,
  "unrecoverable": true,
  "detected_at": "…",
  "note": "source log did not retain the checkpoint window"
}
```

The same check runs after a successful final drain. It is evaluated even when
the manager is stopping, because the consumer may already have delivered the
surviving tail and a later drain would then see only the new tail. The ledger is
append-only JSONL (`recovery-gaps.jsonl`) and never claims that specific events
existed in the missing interval.

### 3.6 Container replacement

When the container ID changes:

1. The manager stops the old worker with `container_replaced` and joins it.
2. The old worker performs a bounded final drain with `--previous` and the
   checkpoint overlap window. On success it marks `tail_recovered`.
3. A replacement worker starts on the new container key. It reads the newest
   previous checkpoint for the same pod/container name:
   - `tail_recovered=true` → closes the previous checkpoint as
     `tail_already_recovered` (no duplicate work),
   - otherwise → `kubectl logs --previous --timestamps=true --since-time=…`,
     retried `--previous-log-attempts` times (default 2),
   - success but a later first line → `previous_container_gap`,
   - failure → `previous_logs_unavailable` (unrecoverable) with the kubectl
     stderr note.
4. A `probe` on each reconnect also detects a replacement that happens between
   discovery passes, so the old checkpoint is never advanced from the new
   container's log.

The live container-restart phase exercised step 2: the drain ran at
`14:29:33Z` from checkpoint `14:29:43Z`, exited 0, and produced no new lines
(only already-checkpointed overlap), so no gap or duplicate work was recorded.
The checkpoint shows `closed_reason=tail_already_recovered`,
`tail_recovered=true`, `previous_logs_recovered=true`.

### 3.7 Pod deletion

A removed pod UID with a live worker triggers `pod_deleted`, a bounded final
drain (`--recovery-timeout`, default 30 s) without `-f`, and:

- success → `tail_recovered=true`; if a later first line exists, record
  `source_log_gap`;
- failure with NotFound / unavailable logs → record
  `pod_deleted_before_replay` with the interval
  `[checkpoint, now]`, `timed_out`, and the kubectl error text.

The bridge does not fabricate events for the missing interval and does not
delete the checkpoint immediately.

### 3.8 Spool, quarantine and retry preservation

`DurableSpool` is now thread-safe (one lock around count/write/read/delete), but
its on-disk format, atomic writes, cap, quarantine and retry semantics are
unchanged. The manager owns one spool and one `SpoolFlusher` shared by all
workers. A full spool still drops with an explicit `lost`/`spool_errors` count
rather than blocking or silently succeeding.

### 3.9 CLI

New options (all with environment-variable fallbacks where shown):

| Option | Default | Purpose |
|---|---|---|
| `--checkpoint-dir` | `$QFENSE_CHECKPOINT_DIR` or `~/.qfense/bridge-checkpoints` | checkpoint + gap ledger directory |
| `--overlap-seconds` | `$QFENSE_RECOVERY_OVERLAP` or 10 | replay overlap before the checkpoint |
| `--pod-discovery-interval` | `$QFENSE_POD_DISCOVERY_INTERVAL` or 10 | pod/container discovery period |
| `--checkpoint-persist-interval` | `$QFENSE_CHECKPOINT_PERSIST_INTERVAL` or 1 | minimum checkpoint fsync interval |
| `--recovery-timeout` | `$QFENSE_RECOVERY_TIMEOUT` or 30 | bounded previous/final drain timeout |
| `--reconnect-delay-max` | 30 | per-pod reconnect backoff cap |
| `--previous-log-attempts` | 2 | `--previous` attempts |
| `--previous-log-retry-delay` | 1.0 | delay between `--previous` attempts |
| `--discovery-failures-before-exit` | 0 (retry forever) | bound repeated discovery failures |
| `--legacy-label-stream` | off | compatibility fallback to the old single stream |

`main()` prints the active recovery configuration and the ledger path.

---

## 4. Test matrix

### 4.1 Unit tests — `tests/phase1/test_bridge_recovery.py` (26 tests)

| Required scenario | Test(s) |
|---|---|
| Normal streaming | `test_normal_streaming_persists_checkpoint_and_event_id` |
| Bridge restart | `test_bridge_restart_uses_checkpoint_overlap_and_counts_replay` |
| Stream interruption | `test_stream_interruption_reconnects_and_delivers_both_streams` |
| Pod restart / recreation | `test_pod_recreation_stops_old_uid_and_starts_new_uid`, `test_pod_deletion_without_final_logs_is_an_explicit_gap` |
| Container restart | `test_container_restart_stops_old_container_and_starts_new`, `test_container_replaced_final_drain_uses_previous_logs`, `test_probe_detects_replacement_before_reconnect`, `test_reopening_checkpoint_clears_stale_recovery_markers` |
| Multiple DaemonSet pods | `test_multiple_pods_get_independent_workers`, `test_list_agent_pods_tracks_multiple_containers_and_skips_waiting` |
| Duplicate replay | `test_bridge_restart_uses_checkpoint_overlap_and_counts_replay` (asserts `duplicates` and `replayed`) |
| Overlap replay | `test_overlap_window_avoids_false_gap`, `test_bridge_restart_uses_checkpoint_overlap_and_counts_replay` |
| Logs older than retention | `test_source_log_gap_is_explicit_when_checkpoint_window_is_missing` |
| Log rotation / truncation | same gap test plus the deterministic rotation harness (§5.2) |
| Collector downtime | `test_collector_downtime_spools_then_flushes` |
| Malformed timestamps | `test_parses_nanosecond_rfc3339_and_numeric_offset`, `test_rejects_malformed_timestamps`, `test_splits_timestamped_malformed_and_bare_json_lines`, `test_malformed_timestamps_are_counted_and_never_checkpointed` |
| Full spool | `test_full_spool_with_unavailable_collector_is_counted_lost` |
| Recovery after spool flushing | `test_collector_downtime_spools_then_flushes` |
| Previous container available/unavailable | `test_previous_container_logs_are_replayed_when_available`, `test_previous_container_unavailable_is_an_explicit_gap` |
| Command safety | `test_since_time_is_omitted_unless_valid`, `test_naive_since_time_is_rejected`, `test_formats_only_rfc3339_for_since_time` |
| Checkpoint identity | `test_keys_are_independent_per_pod_and_container_identity`, `test_checkpoint_round_trip_and_latest_for` |

The recovery tests use fake `kubectl` processes and a fake collector; they do
not weaken or replace the Phase 0/Phase 1 suites.

### 4.2 Suite results

```text
tests/phase0  : Ran 26 tests … OK
tests/phase1  : Ran 95 tests … OK
```

Phase 1 is 69 pre-existing tests plus the 26 recovery tests. No existing test
was modified to make GAP 2 pass.

---

## 5. Live and deterministic evidence

### 5.1 Live K3s harness

Tool: `docs/evidence/phase1-followup/tools/recovery_harness.py`
Raw output: `/tmp/opencode/qfense-gap2/report.json`,
`/tmp/opencode/qfense-gap2/logs/bridge.log`, `/tmp/opencode/qfense-gap2/checkpoints/`
Exit code: `0`.

Environment:

- single-node K3s `v1.37.2+k3s1`, host kernel `5.15.0-203-generic`
- agent pods in `kube-system`, selector `app=qfense-agent`
- Python `3.10.12`
- bridge overlap 10 s, discovery 2 s
- harness-start pod `qfense-agent-qx98p`, UID
  `3b420149-e7f9-490f-949f-064b69bfa97a`

Per-phase results (producer IDs are compared by kubelet wall clock; `in DB`
means the exact producer `event_id` is present):

| Phase | Producer IDs | In DB | Recovery time | Notes |
|---|---:|---:|---:|---|
| Normal streaming | 6 | 6 | 0.001 s | baseline checkpoint created |
| Bridge restart | 6 | 6 | 0.000 s | `replayed=6`, `duplicates=6` |
| `kubectl` child killed | 6 | 6 | 0.205 s | reconnect child observed; no gap |
| Collector downtime | 9 | 9 | 0.201 s | spool peak 9, flushed to 0 |
| Container restart | 6 | 6 | 0.000 s | new container ID `09f7ea22…`, restart count 1; previous drain ran |
| Pod recreation | 6 | 6 | 0.001 s | new UID `87a74bc1…`; one expected pod-deletion gap |
| Duplicate replay | 45 replayed | — | — | 45 duplicates, DB rows 60→60 |
| Full spool (max 2) | 9 | 2 | — | 7 `lost` by design; `spool_errors=7` |

Final producer-vs-DB comparison:

```text
producer events             45
DB rows                     62
DB unique event_id          62
DB duplicate rows            0
producer IDs missing in DB   0
DB-only IDs                 17  (pre-existing rows from earlier runs)
```

The 17 DB-only IDs predate this harness window; they are not harness producers
and are not counted as missing.

Collector-downtime detail: the final bridge summary shows `spooled=9`,
`spool_flush_delivered=9`, `spool_pending=0`, `delivery_errors=9`,
`retries=9`, `lost=0`. This is the existing spool/replay path working under a
real collector outage.

Full-spool detail (separate replay process):

```text
received=9 delivered=0 delivery_errors=9 retries=0
spooled=2 spool_errors=7 lost=7 spool_pending=2
flush_before_replay={'delivered': 2, 'quarantined': 0, 'deferred': 0}
```

The 7 losses are explicit and bounded by `--spool-max-events=2`; the 2 spooled
events were delivered after the collector returned.

Gap record from the live run:

```json
{
  "kind": "pod_deleted_before_replay",
  "pod_name": "qfense-agent-qx98p",
  "pod_uid": "3b420149-e7f9-490f-949f-064b69bfa97a",
  "container_name": "qfense-agent",
  "container_id": "09f7ea22e593b564361af02ed6abe7cfc0e73fe2afe13d26acd19f1f95e60fad",
  "from_timestamp": "2026-11-29T14:29:50Z",
  "to_timestamp": "2026-11-29T14:29:52.330778Z",
  "overlap_seconds": 10.0,
  "unrecoverable": true,
  "note": "error: error from server (NotFound): pods \"qfense-agent-qx98p\" not found in namespace \"kube-system\""
}
```

This is the bounded discovery/final-drain window after the old pod was removed.
It is not proof that events were emitted in that interval; it is proof that the
bridge could no longer read the source and therefore refuses to claim success.

Final live checkpoint summaries:

| Pod | Container | Restart | Closed reason | Tail recovered | Previous recovered |
|---|---|---:|---|---|---|
| `qfense-agent-qx98p` | `64f3b410…` | 0 | `tail_already_recovered` | yes | yes |
| `qfense-agent-qx98p` | `09f7ea22…` | 1 | `pod_deleted` | no | n/a |
| `qfense-agent-msfms` | `4afb4279…` | 0 | `manager_stopped` | yes | n/a |

### 5.2 Deterministic rotation/retention harness

Live K3s retention is controlled by the runtime and is not deterministic to
rotate on demand, so a second harness runs the real `bridge.py` against an
ordinary-file fake kubelet:

- tool: `docs/evidence/phase1-followup/tools/rotation_harness.py`
- fake kubectl: `docs/evidence/phase1-followup/tools/fake_kubectl.py`
- output: `/tmp/opencode/qfense-rotation/report.json`
- exit code: `0`, 16 unique producer IDs seen, 24 duplicates (all filtered by
  `event_id` in the fake collector)

| Phase | Result |
|---|---|
| A. Normal streaming | `e1..e3` delivered; checkpoint advanced |
| B. Retention drop (log rewritten without the checkpoint window) | `e4..e6` delivered; `source_log_gap` recorded for `10:00:03Z`→`10:00:30Z`; overlap replay observed |
| C1. Container replaced while following | `Draining previous container logs`; old container closed `tail_already_recovered`; new container `e7..e9` delivered |
| C2. Crash at replacement | fresh worker logged `Recovering previous container logs` (`previous_log_replays=1`), recovered the previous tail, delivered `e10..e13`; malformed prefix counted (`malformed_timestamps=2`) and never used as a cursor |
| E. Pod deletion before a final drain | new pod `e15..e16` delivered; `pod_deleted_before_replay` recorded for the old pod |

Raw gap records:

```json
{"kind":"source_log_gap","container_id":"container-old","from_timestamp":"2026-11-29T10:00:03Z","to_timestamp":"2026-11-29T10:00:30Z","unrecoverable":true,"note":"source log did not retain the checkpoint window"}
{"kind":"pod_deleted_before_replay","container_id":"container-new2","from_timestamp":"2026-11-29T10:01:40Z","unrecoverable":true,"note":"error: error from server (NotFound): pods \"fake-agent\" not found"}
```

The retention phase intentionally rewrote the log with newer events only, so
there were no events in the dropped interval to miss. The value of the test is
that the bridge reports the unreadable interval instead of silently treating the
new tail as contiguous.

### 5.3 Design acceptance mapping

| ID | Design scenario | Evidence |
|---|---|---|
| A-1 | Collector stops, events, restarts | Live collector downtime: 9/9, spool peak 9 → 0 |
| A-2 | Kill `kubectl` child | Live `kubectl_kill`: 6/6, reconnect 0.205 s |
| A-3 | Delete a pod before the bridge reads | Live pod recreation + `pod_deleted_before_replay`; unit test |
| A-4 | Rotate/truncate pod log | Deterministic retention phase `source_log_gap`; unit test |
| A-5 | Clock skew between kubelet and producer | Only kubelet timestamps are used; overlap absorbs ordering skew. No artificial skew run was performed. |
| A-6 | Bridge crash between read and checkpoint commit | Checkpoint advances after yield; replay overlap; duplicate replay 45/45 filtered |
| A-7 | Multiple pods / nodes | Multiple pods and multiple containers covered by unit tests; live run is single-node K3s, so multi-node is not live-tested |

---

## 6. What each counter means

| Counter | Meaning |
|---|---|
| `received` | lines accepted from a stream |
| `delivered` | events accepted by the collector (including duplicate responses) |
| `replayed` | lines read during a replay (`--since-time`/final drain) |
| `duplicates` | collector reported the `event_id` already existed |
| `lost` | events dropped because the durable spool was full |
| `spooled` | events written to the spool |
| `spool_errors` | spool write failures (counted as lost) |
| `quarantined` | undeliverable/invalid spool entries moved aside |
| `malformed_timestamps` | lines whose kubelet prefix was not RFC3339 |
| `untimestamped_lines` | JSON lines without a kubelet prefix |
| `streams` / `reconnects` | follow streams started / reconnected |
| `source_unavailable` | `kubectl` reported NotFound for the source |
| `container_replaced` | a reconnect probe saw a new container ID |
| `previous_log_replays` | `--previous` drains attempted |
| `unrecoverable_gaps` / `gap_kinds` | ledger total and per-kind counts |
| `recovery_warnings` | non-unrecoverable recovery anomalies (e.g. invalid checkpoint timestamp) |

---

## 7. Known loss conditions and limitations

1. **Kubelet retention wins.** If the missing interval has already been rotated
   away, Option A reports the gap and cannot recover it. The live deployment
   should document/increase `containerLogMaxSize`/`containerLogMaxFiles` or the
   runtime equivalent.
2. **Pod deletion.** Once the pod and its container log are gone, only a final
   bounded drain can help. A longer discovery interval or a slow API increases
   the unrecoverable window.
3. **Full local spool.** The existing cap still drops events with explicit
   `lost`/`spool_errors` counters. GAP 2 does not add backpressure or reserved
   disk.
4. **Within-log loss.** Kubelet timestamps show the window between the last
   checkpointed line and the first available line. If a middle line disappears
   while earlier and later lines remain, Option A sees contiguous timestamps and
   cannot detect it. `producer_sequence` would be required for that; see §8.
5. **Clock/ordering.** Kubelet timestamps are receive timestamps, not a durable
   offset. Overlap is a heuristic; events with identical or non-monotonic
   kubelet timestamps are still deduplicated by `event_id`.
6. **Multi-node.** The code is per-pod and does not assume a node. The live
   evidence is single-node K3s; cross-node checkpoint independence is covered
   only by unit tests.
7. **Bridge downtime longer than source retention.** Events produced after the
   checkpoint and rotated before the bridge returns are unrecoverable; the gap
   record is the only evidence.
8. **Malformed timestamps.** Such lines are delivered but never become a
   checkpoint cursor. A long run of malformed lines can force a full replay.

---

## 8. `producer_instance_id` / `producer_sequence` decision

Investigated before changing the schema.

Facts:

- `agent_instance` is the pod UID in live events.
- `event_id` is
  `<sanitized agent_instance>-<timestamp_monotonic_ns>-<pid>-<global_seq>`.
- The loader's global sequence resets on loader restart.
- The v1 schema has no producer sequence field, and the DB unique index is on
  `event_id`.

Conclusion: **do not add `producer_instance_id`/`producer_sequence` for GAP 2.**
Kubelet RFC3339 timestamps plus per-container checkpoints already provide
replay and interval-gap detection, and `event_id` already provides idempotent
deduplication. A producer sequence would add intra-log loss detection (a missing
middle line), but it would require a schema/version bump, loader changes and
migration work, and it does not help when the whole retained window is gone.
The residual limitation is recorded in §7.4. If intra-log loss detection becomes
a requirement, it should be a separate schema increment, not folded into this
recovery change.

---

## 9. Artifacts

| Path | Purpose |
|---|---|
| `bridge.py` | GAP 2 implementation and CLI |
| `tests/phase1/test_bridge_recovery.py` | 26 deterministic recovery tests |
| `docs/evidence/phase1-followup/tools/recovery_harness.py` | live K3s fault/recovery harness |
| `docs/evidence/phase1-followup/tools/rotation_harness.py` | deterministic retention/rotation harness |
| `docs/evidence/phase1-followup/tools/fake_kubectl.py` | fake kubelet log source |
| `/tmp/opencode/qfense-gap2/report.json` | live metrics, producer/DB comparison, gaps, checkpoints |
| `/tmp/opencode/qfense-gap2/logs/bridge.log` | raw live bridge/recovery output |
| `/tmp/opencode/qfense-rotation/report.json` | deterministic retention/rotation metrics |

Temporary live artifacts are not committed; the harnesses regenerate them.

---

## 10. Reproduce

```bash
cd /home/abdullah/QFense-eBPF-Agent

python3 -m py_compile bridge.py

cd tests/phase0 && python3 -m unittest discover -s . -p 'test_*.py'
cd ../phase1 && python3 -m unittest discover -s . -p 'test_*.py'

# Deterministic retention/rotation (no cluster required)
cd /home/abdullah/QFense-eBPF-Agent
python3 docs/evidence/phase1-followup/tools/rotation_harness.py

# Live K3s faults (requires kubectl access and the agent DaemonSet)
python3 docs/evidence/phase1-followup/tools/recovery_harness.py
```

---

## 11. Review status

Implementation, deterministic tests, live K3s recovery evidence and the
producer/DB comparison are complete on `phase1-gap2-recovery`. The accepted tags
and `main` are untouched, and no push/merge was performed. This document is the
stop point requested for GAP 2 review.
