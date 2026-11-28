# GAP 2 — Durable source-event recovery: design comparison

**Status:** DESIGN / INVESTIGATION COMPLETE. No transport redesign is
implemented in this follow-up. The only production bridge change in this branch
is the clean-stream reconnect defect fix documented in `GAP3-FAULTS.md`.

**Delivery contract:** at-least-once from source logs to the collector, plus
idempotent ingestion keyed by `event_id`. This is **not** exactly-once.

## 1. Current implementation facts

Evidence source: `bridge.py`, `web_dashboard.py`, and the live fault run in
`raw/gap3/`.

- The bridge follows `kubectl logs -f -l app=qfense-agent` (one label-selected
  stream, no `--timestamps`, no `--since-time`, no per-pod identity).
- On every bridge start, `kubectl logs -f` begins at the beginning of the
  current pod log and then follows. A bridge or pod restart therefore replays
  old lines. The fault run observed 10 pre-window rows in the database from this
  startup replay. They are valid events, but they consume bridge/spool work
  again.
- The durable outbox is a directory of one-JSON-file-per-event entries, written
  atomically and deleted after successful delivery. It has `--spool-max-events`
  (default 10,000), no time-based retention, no byte quota, and no segment
  rotation.
- The dashboard enforces a partial unique index on non-empty `event_id` and uses
  `INSERT OR IGNORE`; retries and duplicate replays are idempotent. A duplicate
  is reported as success so the bridge can safely retry after a lost response.
- The `events` table has no retention/pruning job. The dedup archive also grows.
  The operator owns database backup and pruning.
- The bridge's reconnect budget is for consecutive failures. A clean
  `kubectl logs` exit was previously treated as operator shutdown; GAP 3 showed
  that a DaemonSet rollout also exits cleanly, so the default is now to
  reconnect (see `GAP3-FAULTS.md`).
- Kubelet log retention/rotation is outside QFense control and is not currently
  measured or configured by the repository.

## 2. Failure and data-loss matrix

`A` = per-pod replay with RFC3339 overlap/gap detection.
`B` = node-local append-only source spool.
`Current` = label-selected `kubectl logs -f` plus the existing durable outbox.

| Failure | Current | Option A | Option B |
|---|---|---|---|
| Collector/API down for minutes | Events spool in the bridge until the event cap; then loss | Same outbox behavior; replay can recover from source logs while kubelet retains them | Source spool absorbs events until the node quota; then loss |
| `kubectl` child killed | Reconnects; whole pod log is replayed; duplicates filtered by DB | Reconnects per pod from checkpoint with overlap; duplicates filtered | Bridge reads spool from offset; duplicates possible after crash, filtered |
| Bridge process restarts | Replays whole pod log from the beginning | Resumes each pod from checkpoint minus overlap | Resumes from last committed spool offset |
| DaemonSet pod replacement | Reconnects after the fix, but no per-pod identity/checkpoint; old pod logs may be gone | Checkpoint per pod UID; old pod deletion is detectable; unrecoverable gap is reported | Events were already written to node spool; pod replacement does not lose them |
| Pod deleted before bridge reads | Lines unavailable after kubelet/pod cleanup | Detectable gap; cannot recover missing lines | Spool survives pod deletion (subject to node disk) |
| Node reboot | Bridge memory/spool state on local disk; source logs depend on kubelet persistence | Checkpoint may survive; source logs may not | Spool can survive if on persistent node disk and fsync policy is correct |
| Log rotation/truncation | Silent gap; no detection | Detect by comparing first available timestamp with checkpoint; report gap | Spool is independent of kubelet rotation; own rotation/quota needed |
| Duplicate replay | IDs deduplicated in DB; no exactly-once | Same | Same |
| Disk full | Outbox write fails; event is lost after retries | Same | Agent spool write fails; loss unless backpressure/reserve |
| Clock skew | Kubelet timestamps only; no ordering guarantee | Kubelet timestamps for checkpoints, producer event IDs for identity; overlap handles skew | Sequence/offset in spool, no wall-clock offset assumption |
| Multi-node | One label stream across pods; no node-local durability | Works, but one checkpoint per pod UID | Needs per-node spool plus aggregation/cleanup |

## 3. Option A — best-effort per-pod replay with RFC3339 overlap/gap detection

### 3.1 Shape

1. Resolve pods by label and record `metadata.uid`, pod name, node, and
   container ID.
2. Keep a small checkpoint per pod UID/container ID:
   `{pod_uid, container_id, last_kube_timestamp, last_event_id, updated_at}`.
3. Run one `kubectl logs <pod> --timestamps=true --since-time=<checkpoint -
   overlap>` stream per pod. Use an overlap window (for example 10 seconds) so a
   crash between reading a line and committing the checkpoint does not create a
   gap.
4. On reconnect, if the first available timestamp is later than
   `checkpoint + overlap`, emit an explicit `gap_detected` record with the
   missing interval. Do not pretend the gap was recovered.
5. Deduplicate by `event_id` at the API. The checkpoint is an optimization and
   a gap detector, not a stable log offset.
6. On pod deletion, retain the checkpoint for a bounded period, mark the pod
   closed, and report whether its last timestamp was reached.

### 3.2 Why RFC3339 is acceptable here

`kubectl logs --timestamps` returns kubelet receive timestamps in RFC3339 form.
These are not a durable offset and are not the producer's monotonic clock. They
are useful only for a bounded overlap query and for gap detection. The event
`event_id` and `timestamp_monotonic_ns` remain the identity and ordering inputs.

### 3.3 Costs and risks

- More `kubectl` processes (one per pod) and more API server load.
- Checkpoint state must be durable and concurrency-safe.
- Pod UID reuse is not a concern, but container restarts within a pod need a new
  checkpoint keyed by container ID or restart count.
- Kubelet log retention can still delete the missing interval; A reports the gap
  but cannot recover it.
- No DaemonSet/agent change and no new hostPath, so the security surface is
  smaller than Option B.

### 3.4 Storage/retention assumptions

- Checkpoints are small (kilobytes per pod) and can live beside the bridge
  spool.
- Source retention is whatever kubelet/container runtime provides. The
  deployment must document `containerLogMaxSize`/`containerLogMaxFiles` or the
  equivalent runtime policy.
- The collector database remains unbounded unless a retention job is added.

## 4. Option B — node-local append-only source spool

### 4.1 Shape

1. The node agent (loader or a small sidecar) writes every accepted event to a
   node-local append-only spool before any network attempt.
2. Spool format: length-prefixed or newline-delimited records with sequence
   number, CRC, event ID, and producer timestamp. Segment files rotate by size
   and age.
3. A bridge/tailer reads segments with a durable committed offset, acknowledges
   after the collector returns success or duplicate, and deletes/rotates only
   after the retention window.
4. Crash recovery scans the last segment, validates CRC, truncates a torn tail,
   and resumes from the last committed offset. Duplicates after a crash are
   expected and filtered by `event_id`.
5. Quota policy: hard cap plus reserved free space; when full, either block the
   producer (backpressure) or drop with an explicit counter/alert. Silent loss is
   not acceptable.

### 4.2 Benefits

- Survives collector/API outages, bridge restarts, pod deletion and (with a
  persistent node path and correct fsync) node reboot.
- Does not depend on kubelet log retention for the spooled window.
- Provides a natural place for sequence/gap accounting and disk-pressure
  metrics.

### 4.3 Costs and risks

- Requires a DaemonSet/agent change and a hostPath or dedicated node volume.
- HostPath security, SELinux/AppArmor, disk lifecycle, inode exhaustion, and
  cleanup are new operational concerns.
- Needs crash-consistent append/fsync and corruption handling.
- Needs per-node aggregation and a multi-node retention story.
- Still at-least-once, still duplicate-capable, still loses events if the node
  disk fills or the agent dies before the write is durable.

## 5. Recommendation

Implement **Option A first** as the next bounded increment:

- It fixes the highest-value gap (per-pod checkpoint and explicit gap
  detection) without changing the DaemonSet, host mounts, or privilege model.
- It gives the project measured evidence for kubelet retention and gap rates
  before committing to a node spool.
- It keeps the current idempotent API and at-least-once contract.

Keep **Option B** as the target only if the durability requirement includes
surviving pod deletion, kubelet log rotation, or a node-local collector outage
longer than the source-log retention window. Option B should not be started
until its disk/quota/corruption acceptance tests and security review are
approved.

## 6. Acceptance test plan (not yet implemented)

| ID | Scenario | Expected |
|---|---|---|
| A-1 | Collector stops, 100 events, restarts | All 100 source IDs appear once; no duplicate rows; recovery time recorded |
| A-2 | Kill `kubectl` child for one pod | Stream reconnects; overlap dedup; no gap if source retained |
| A-3 | Delete a pod before bridge reads | Checkpoint retained; explicit gap/dropped record; no fabricated event |
| A-4 | Rotate/truncate pod log | Gap detector reports the lost interval; no silent success |
| A-5 | Clock skew between kubelet and producer | Overlap still dedups by event ID; no false gap if within window |
| A-6 | Bridge crash between read and checkpoint commit | At-least-once replay; DB remains idempotent |
| A-7 | Two pods on two nodes | Independent checkpoints and gap records; no cross-pod attribution |
| B-1 | Collector down, bridge restarted, pod deleted | Spool delivers all events within quota |
| B-2 | Torn tail / crash during append | CRC/truncate recovery; no corrupt event delivered |
| B-3 | Disk full / quota exhausted | Explicit backpressure/drop counter; no silent loss |
| B-4 | Segment rotation and cleanup | No duplicate delivery after rotation; retention honored |
| B-5 | HostPath permission/SELinux denial | Agent fails visibly; no partial silent drop |

## 7. Out of scope for this follow-up

- No `kubectl` checkpoint implementation.
- No DaemonSet/hostPath spool implementation.
- No claim of exactly-once delivery.
- No change to the event schema or `event_id` semantics.
