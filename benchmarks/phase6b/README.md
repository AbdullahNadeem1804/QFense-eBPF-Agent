# Phase 6B — expanded performance and reliability evaluation

This directory evaluates the Phase 4 multi-library instrumentation path and the
Phase 3 static/runtime correlation path on the same host. It is an evaluation
harness, not a new agent feature.

## What is measured

- One paired workload per supported adapter: OpenSSL, BoringSSL, GnuTLS and Go.
- Dense high-volume runs per adapter.
- Three host crypto libraries generating at the same time.
- Three container-local libraries generating at the same time (OpenSSL,
  BoringSSL and GnuTLS), plus an isolated Go container lifecycle run.
- Agent start-to-attach and stop-to-exit, container start and stop, and
  container-local attach.
- CPU, RSS, wall time, p50/p95/p99 observation latency, throughput, event
  loss, ring-buffer drops and container attribution.
- Bridge replay throughput and loss, direct ingest latency, SSE delivery for a
  slow client, high-volume delivery for a burst client, high-volume replay, and
  bridge interruption/spool recovery.
- Correlation wall time, CPU, RSS, processing time and pair counts on generated
  scaling fixtures and on real Phase 6B events.

## Method

All paired trials run the **same workload binary** twice: once with the loader
container stopped (baseline) and once with the real CO-RE loader running in a
privileged Docker container with `--pid=host`. Pair order is randomized with a
recorded seed. One unrecorded warm-up per mode precedes the recorded pairs.

Baseline and agent workloads are byte-identical. The only difference is the
loader's presence. Workload elapsed time is the workload's own
`CLOCK_MONOTONIC` interval (or the concurrent span for multi-process runs), so
process startup is excluded. Observation latency is Docker log receive time
minus the event's `timestamp_monotonic_ns`, not the eBPF program duration.

The loader is the Phase 4 build, not a patched K3s DaemonSet. K3s remains
running but is not toggled. This keeps agent start/stop observable and uses the
same Docker path validated in Phase 4.

Container tests run each library in its own `ubuntu:22.04` container with
`--network=host`. BoringSSL and GnuTLS are kept mapped by a long-lived holder so
the agent can attach before a short workload. OpenSSL uses the host library
mounted into the container. For the multi-container run the agent is given a
*separate copy* of the host OpenSSL library so its host attachment does not
share an inode with the container's OpenSSL instance. Go is run separately in
its own container from a mounted static binary.

A Go workload uses only the adapter's entry probes, so it emits
`Keygen Started` and never claims success. `QFENSE_START_DELAY_MS` is applied
before the first key generation, and `QFENSE_SKIP_TLS=1` removes TLS handshake
key generation so the event count is exact and reproducible.

## Run

```bash
cd benchmarks/phase6b
./run_all.sh
```

Individual stages:

```bash
python3 run_bench.py --trials 10 --out raw
python3 bench_ingest.py --out raw/ingest
python3 bench_correlation.py --out raw/correlation
python3 analyze.py
```

Prerequisites: Docker, a privileged loader image (`QFENSE_AGENT_IMAGE`,
default `qfense-core:v1`), the host libraries used by Phase 4, the BoringSSL
and GnuTLS development headers, and Go under `/tmp/opencode/tools/go`.
`run_all.sh` rebuilds every workload.

The harness deletes per-trial SQLite databases and spool directories after
counting them. Only compact CSV/JSON measurements are retained.

## Output

```
raw/environment.json
raw/run.json
raw/trials.csv
raw/event_latencies.csv
raw/go_event_id_check/trials.csv
raw/go_event_id_check/event_latencies.csv
raw/real_events.ndjson
raw/analysis.json
raw/summary.md
raw/ingest/replay_trials.csv
raw/ingest/high_volume.csv
raw/ingest/recovery.csv
raw/ingest/direct_posts.csv
raw/ingest/sse_slow.csv
raw/ingest/summary.json
raw/correlation/trials.csv
raw/correlation/summary.json
```

`raw/event_latencies.csv` contains one row per observed event. It is the
largest file and is intentionally not aggregated away. The retained full-run
file was written before the `event_id` column was added;
`raw/go_event_id_check/event_latencies.csv` is the focused Go rerun that keeps
event IDs.

## Caveats

- Phase 6A used a K3s DaemonSet and a different host/library mix. Only
  workloads with the same operation count and shape are compared directly.
  `openssl_high` (2,000 EC key generations, 6,000 events) matches Phase 6A
  `high_volume_ec`; other Phase 6B workloads are not presented as direct
  improvements. Phase 6A used v1.1 bridge events and an earlier dashboard; the
  Phase 6B ingestion results include the Phase 4/5 schema columns and are not
  an apples-to-apples bridge comparison.
- The loader CPU counter is read from `/proc` with 10 ms scheduler ticks, so
  very short trials have coarse agent CPU resolution.
- Event observation latency includes Docker log transport and can be inflated
  by a burst; it is not the eBPF program runtime.
- The dashboard is Flask's development server with a bounded 100-event SSE
  queue. The recorded 3,000-event burst was delivered with no loss because the
  HTTP producer rate stayed below the SSE consumer rate; this does not prove
  that the bounded queue can never drop. Any such drop is backpressure
  behavior, not SQLite loss.
- The direct-POST stage runs 500 posts. A SQLite checkpoint near post 458
  inflates the full-run p95; the first 300 posts are used for comparison with
  Phase 6A's 300-post workload.
- In 4 of 30 Go trials one extra `crypto/ecdsa.GenerateKey` entry event was
  observed (three `container_go` trials and one `go_high` trial). A focused
  10-pair ID-preserving rerun of the Go workloads reproduced this once
  (`container_go`: 102 events, 102 distinct event IDs, 22 ECDSA entries against
  21 expected, zero drops); see `raw/go_event_id_check/`. This is an overcount,
  not event loss or a replayed delivery. Whether the probe fired twice or the
  function ran an extra time was not established and is recorded rather than
  hidden.
- An early full pass measured every workload roughly 2× slower in both
  baseline and agent modes. A repeat after the host cooled returned to Phase 6A
  levels; the stable repeat is retained. Paired comparisons are within the same
  pass, but absolute cross-run numbers still depend on host frequency and load.
- The host is a single VM. CPU frequency scaling and noisy neighbours remain
  uncontrolled.
