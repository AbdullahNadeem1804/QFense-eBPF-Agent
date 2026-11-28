# GAP 3 — Live reconnect and fault-injection results

**Status:** PASS WITH ONE DEFECT FOUND AND FIXED.
**Environment:** isolated single-node K3s `v1.37.2+k3s1`, kernel
`5.15.0-203-generic`, QFense DaemonSet `qfense-agent`, local temporary
dashboard/DB on `127.0.0.1:5015`, and a local TCP proxy on `127.0.0.1:5016`.
**Harness:** [`tools/fault_harness.py`](tools/fault_harness.py).
**Raw run:** [`raw/gap3/summary.json`](raw/gap3/summary.json),
[`raw/gap3/run-console-3.txt`](raw/gap3/run-console-3.txt),
[`raw/gap3/bridge.txt`](raw/gap3/bridge.txt).

## 1. What the harness does

The harness starts a temporary SQLite database and dashboard, a local proxy in
front of the ingest endpoint, and the real `bridge.py` against the live K3s
agent logs. Every phase generates unique host OpenSSL events, interrupts the
path in a controlled way, and compares producer event IDs from
`kubectl logs --timestamps` with database event IDs.

It never deletes the DaemonSet, never changes the cluster network, and never
uses destructive node operations. The only cluster mutation is
`kubectl rollout restart ds/qfense-agent` and the two isolated test pods.

## 2. Fault matrix and final results

Final run timestamps: `2026-11-28T21:25:58Z` to `2026-11-28T21:26:18Z`.

| Phase | Fault / interruption | Producer events | Recovered | Missing | Recovery time | Spool | Bridge state |
|---|---|---:|---:|---:|---:|---:|---|
| Normal | None | 6 | 6 | 0 | 0.000 s | 0 | alive |
| Collector downtime | Dashboard stopped, then restarted | 9 | 9 | 0 | 0.402 s | 9 | alive |
| `kubectl` kill | Log-stream child SIGKILLed | 6 | 6 | 0 | 0.603 s | — | alive |
| API connectivity | Proxy stopped, then restarted | 6 | 6 | 0 | 0.201 s | 6 | alive |
| DaemonSet restart | `kubectl rollout restart ds/qfense-agent` | 6 | 6 | 0 | 0.001 s | — | alive |
| Duplicate replay | 33 already-ingested events replayed | 33 replayed | 33 duplicates | 0 | — | 0 | — |
| Bounded spool | 9 events, dashboard down, spool max 5 | 9 | 5 | 4 | — | 5 → 0 | exited after flush |

Overall in the measured window:

```text
producer_events       42
db_rows               48
db_unique_event_ids   48
recovered             38
missing                4
db_duplicate_rows      0
spool_peak             9
retries               21
reconnects             2
```

The four missing events are exactly the events rejected when the deliberately
tiny 5-event spool was full. They are expected loss for this bounded-spool test,
not a regression. The default spool limit is 10,000 events; the test used 5 to
force the overflow path.

The 48 database rows include 10 events produced **before** the measured window.
They were replayed from the current agent pod log when the bridge started. They
are valid pre-window backlog, not duplicates and not part of the 42-event
producer set. This is direct evidence of the GAP 2 "whole pod log replay on
bridge start" behavior.

## 3. Defect found: clean `kubectl` exit stopped the bridge

### 3.1 Pre-fix observation

The first run
([`raw/gap3/run-console-prefix.txt`](raw/gap3/run-console-prefix.txt)) showed:

```json
{
  "name": "after_restart",
  "bridge_alive": false,
  "producer_events": 6,
  "recovered": 6
}
```

The bridge process had exited after the DaemonSet rollout. The six post-restart
events were only recovered later by the manual duplicate-replay phase, so the
"recovered: 6" did not mean live recovery.

Cause: `follow_kubectl()` had:

```python
if return_code == 0:
    break
```

`kubectl logs -f` exits with status 0 when the followed pod terminates. During a
DaemonSet rollout that is a normal pod replacement, not an operator shutdown.
The bridge therefore stopped following the new pod.

### 3.2 Fix

`bridge.py` now reconnects on a clean stream exit by default. An explicit
`--stop-on-clean-exit` flag preserves one-shot semantics for tests/operators who
want the old behavior. Operator interruption is still handled by the existing
`KeyboardInterrupt` path.

New regression test:
`test_clean_stream_exit_reconnects_by_default` in
`tests/phase1/test_bridge_delivery.py`.

### 3.3 Post-fix observation

Final run:

```json
{
  "name": "after_restart",
  "bridge_alive": true,
  "producer_events": 6,
  "recovered": 6,
  "missing": [],
  "recovery_seconds": 0.001
}
```

The bridge log also shows two reconnect events and no fatal exhaustion:

```text
[!] kubectl log stream exited with status -9
[!] Reconnecting kubectl log stream in 1s (failure streak 0/20)
[!] Reconnecting kubectl log stream in 1s (failure streak 0/20)
[*] Bridge stopped by operator.
```

The first reconnect is the SIGKILLed `kubectl` child; the second is the
DaemonSet pod replacement.

## 4. Duplicate replay

The harness selected 33 events already present in the database, replayed them
through `bridge.py --log-file` with spooling disabled, and compared row counts:

```text
replayed=33
before_rows=43
after_rows=43
duplicates=33
delivery_errors=0
db_duplicate_rows=0
```

The partial unique index and `INSERT OR IGNORE` made the replay idempotent. No
new row was inserted. This is the at-least-once plus idempotent-ingestion
contract; it is not an exactly-once claim.

## 5. Bounded spool / extended outage

To avoid contamination from the whole-pod-log backlog, the spool-limit phase
replayed only the nine events produced in that phase:

```text
received=9
delivered=0
spooled=5
spool_errors=4      # durable spool is full (5 events)
delivery_errors=9
spool_pending=5
```

After the dashboard returned:

```text
Spool flush before replay: {'delivered': 5, 'deferred': 0}
spool_pending=0
recovered=5
missing=4
```

This is the intended bounded behavior. It also shows the operational risk:
a bridge restart or a long outage near the spool cap can lose new events behind
old backlog if the cap is too small. A production deployment must size the
spool and alert on `spool_errors`.

## 6. Reproduction commands

```bash
cd /home/abdullah/QFense-eBPF-Agent
python3 /tmp/opencode/qfense-followup/fault_harness.py
```

The harness is committed at
[`tools/fault_harness.py`](tools/fault_harness.py). It uses:

- `QFENSE_DB=/tmp/opencode/qfense-followup/faults/qfense.db`
- dashboard `127.0.0.1:5015`
- proxy `127.0.0.1:5016`
- bridge spool `/tmp/opencode/qfense-followup/faults/spool`
- `kubectl --timestamps=true --since-time=...` for producer/DB reconciliation

## 7. Limitations of this fault run

- Single node, single DaemonSet pod. No multi-node partition or API-server HA
  test.
- Recovery time is "time until the producer event ID is visible in the DB",
  measured by 200 ms polling. It is not an end-to-end cryptographic latency.
- The temporary dashboard uses a local SQLite file, not the production database.
- The spool-limit phase is a controlled replay of captured live events, not a
  live stream, specifically to isolate the spool bound from pod-log backlog.
- The harness stops the normal bridge with SIGINT after the phases; the bridge
  prints `Bridge stopped by operator` but not the final summary block.
- No destructive network/cluster operations were performed outside the isolated
  test workload.
