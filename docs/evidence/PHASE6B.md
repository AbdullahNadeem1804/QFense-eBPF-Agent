# Phase 6B — expanded performance and reliability evaluation

Status: measured on the Phase 4 multi-library loader and the Phase 3
static/runtime correlation path. This phase evaluates those paths; it does not
add instrumentation and does not start a later phase.

- Branch base: `phase4-multi-library` at `3d4a6dc` (not pushed)
- Harness: `benchmarks/phase6b/`
- Raw artifacts: `benchmarks/phase6b/raw/`
- Machine-readable analysis: `benchmarks/phase6b/raw/analysis.json`
- Agent under test: the repository's CO-RE loader from commit `3d4a6dc`, run in
  a privileged Docker container with `--pid=host`

## 1. Scope

Phase 6B re-runs the Phase 6A questions against the multi-library agent and adds
the cases that Phase 4 made possible:

1. one paired workload for each supported adapter — OpenSSL, BoringSSL, GnuTLS
   and Go — plus a dense run for each;
2. all three OpenSSL-family/native libraries generating on the host at once;
3. three libraries generating in three containers at once, with container
   attribution checked from the observed events;
4. an isolated Go container lifecycle run;
5. agent start-to-attach, stop-to-exit, container start/stop and
   container-local attachment;
6. event loss, ring-buffer drops, observation latency, throughput, CPU, RSS and
   scaling with event count;
7. bridge replay, direct ingest, SSE delivery, high-volume replay and
   interruption/spool recovery;
8. correlation timing and resource use on generated scaling fixtures and on
   real Phase 6B events.

Out of scope: multi-node clusters, sustained overload, production WSGI servers,
kernel variants and any optimization work.

## 2. Environment

Captured in `raw/environment.json` after the measurement pass.

| Item | Value |
|---|---|
| Host | `qfense`, Linux VM, kernel `5.15.0-204-generic`, x86_64 |
| OS | Ubuntu 22.04.5 LTS (Jammy) |
| CPU | 12th Gen Intel Core i5-1235U, 6 logical CPUs |
| Memory | 2,971,880 kB total, 1,499,272 kB available at capture |
| cgroup | v2 |
| Docker | 29.1.3 |
| Agent image | `qfense-core:v1`, loader mounted from the repository |
| Loader | 964,488 bytes, SHA-256 `662c85b1…dddd77` |
| OpenSSL | 3.0.2 (host library and CLI) |
| GnuTLS | 3.7.3-4ubuntu1.9 |
| BoringSSL | `/tmp/opencode/contlibs/libcrypto.so`, SHA-256 `6168ea96…d603d` |
| Go | 1.27.4 |
| GCC | 11.4.0 |
| Python | 3.10.12 |
| Free disk | ~203 MB at capture (the volume was 93% used) |

This is not the same machine state as Phase 6A (K3s DaemonSet, kernel
`5.15.0-203`, 1.9 GB RAM). Cross-phase absolute numbers are only used where the
workload shape is identical, and even then host frequency/load variance is
reported.

## 3. Method

### 3.1 Paired trials

Each pair runs the same workload binary twice: once with no loader container
(`baseline`) and once with the real CO-RE loader (`agent`). Pair order is
randomized from seed `20261130` and recorded in `raw/trials.csv`. One
unrecorded warm-up per mode precedes the ten recorded pairs. The same binary,
arguments and environment are used on both sides; the loader's presence is the
only intended difference.

Workload elapsed time is the workload's own `CLOCK_MONOTONIC` interval. For
host and mixed workloads this excludes process startup. For container runs it
is the harness wall time around the concurrent workload because several
containers run at once. `container_go` also contains a deliberate 1.5 s
pre-workload attach delay, so its elapsed time and throughput are not
comparable with the host Go runs.

Observation latency is the Docker log timestamp minus
`(estimated boot wall time + event.timestamp_monotonic_ns)`. It measures
observation/log delivery, not eBPF program duration.

### 3.2 Why Docker rather than the K3s DaemonSet

Phase 6A toggled a K3s DaemonSet to remove the agent. Phase 6B uses Docker
directly because Docker is the Phase 4-validated path and start/stop of the
loader is observable without patching cluster state. K3s remained running but
was not toggled. The loader container is privileged and uses `--pid=host`.

### 3.3 Adapters and holders

| Adapter | Workload | Notes |
|---|---|---|
| OpenSSL | `openssl-bench` linked to host `libcrypto.so.3` | 3 events per key generation |
| BoringSSL | `bssl-bench` linked to the BoringSSL build | 3 events per key generation |
| GnuTLS | `gnutls-bench` linked to host `libgnutls.so.30` | 3 events per key generation |
| Go | `go-bench` static binary | 1 `Keygen Started` per observed keygen |

BoringSSL and GnuTLS are short workloads, so a long-lived holder keeps their
libraries mapped while the agent scans. The Go host workload uses the same
technique. OpenSSL's host library is long-lived enough for the host workload.

The multi-container run starts one `ubuntu:22.04` container per library,
`--network=host`, with a holder in each container. The agent is given a separate
copy of the host OpenSSL library at `/tmp/opencode/p6b-hostlib/libcrypto.so.3`
so its host attachment does not share an inode with the container's OpenSSL
instance. Container-local attachment is verified from `[attach] … host=0`
records and from the cgroup-to-container mapping.

`QFENSE_SKIP_TLS=1` removes TLS handshake key generation from the Go workload
so the expected event count is exact. `QFENSE_START_DELAY_MS` is applied before
the first keygen; this is why `container_go` wall time is dominated by a fixed
delay rather than cryptography.

### 3.4 Ingestion and recovery

Bridge measurements replay a fixed NDJSON file through the real
`bridge.py --log-file` path into the real Flask dashboard and SQLite store. The
event file is static, so the agent is not in the ingestion path; paired
agent-off/agent-on replays are still reported to show that.

Direct ingest POSTs each event sequentially with one HTTP session. The 500-post
run is recorded in full; the first 300 posts are used for comparison with
Phase 6A's 300-post workload because a SQLite checkpoint near post 458 inflates
the full-run tail.

SSE tests connect a real `/stream` client. The slow-client test posts 300
events at 20 ms intervals. The burst test posts 3,000 events with 16 HTTP
workers. The burst producer remained slower than the SSE consumer, so the
bounded 100-event queue was not saturated; this is recorded as measured rather
than forced.

For recovery, the dashboard is stopped, 2,000 events are replayed against a
dead ingest URL so they enter the durable spool, the dashboard is restarted,
and an empty replay flushes the spool. Spool event count/bytes, offline time,
recovery time and remaining spool are recorded.

### 3.5 Correlation

Correlation scaling uses generated CycloneDX 1.6 inventories and matching v1.2
events. Every component owns a unique library path, so each `Keygen Success`
observation has exactly one honest static candidate. Sizes are 1, 10, 50 and
200 components, ten trials each. The Phase 3 controlled fixture is also run
with its ground truth. A final stage runs the real OpenSSL events captured by
the Phase 6B workload benchmark against a one-component static inventory built
only from the observed library path.

Wall time is external. CPU is the child `ru_utime + ru_stime` delta and peak
RSS is read from `/proc/<pid>/status` while the process runs.

### 3.6 Environmental stability check

An early complete pass measured every workload roughly 2× slower in both
baseline and agent modes (for example, `openssl_high` baseline about 0.090 s
instead of about 0.043 s). Manual runs after the host cooled returned to
Phase 6A-level times. The early pass was discarded and the complete suite was
re-run; only the stable pass is retained. This is host frequency/load variance,
not an agent change, and it is a reminder that absolute single-run numbers on
this laptop-class VM are not stable across long sessions.

## 4. Workload results

All rows are medians of ten pairs from `raw/trials.csv`. `expected` is per
trial. Throughput and latency are agent-mode medians over the ten trials.
`observed`, `loss` and `drops` are totals across all ten agent trials.
`Δ` and `overhead` are paired within each pair, not the difference of the two
medians.

| workload | expected | baseline s | agent s | paired Δ s | overhead % | throughput ev/s | p50 ms | p95 ms | p99 ms | observed | loss | drops |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `openssl_ec` | 600 | 0.005377 | 0.007721 | +0.002359 | +40.22 | 77,714.5 | 23.569 | 44.930 | 46.890 | 6,000 | 0 | 0 |
| `openssl_rsa` | 60 | 2.913543 | 2.819519 | −0.137332 | −4.50 | 21.3 | 0.492 | 0.814 | 1.107 | 600 | 0 | 0 |
| `openssl_high` | 6,000 | 0.042708 | 0.066579 | +0.023537 | +54.66 | 90,118.7 | 227.044 | 425.594 | 445.203 | 60,000 | 0 | 0 |
| `boringssl_full` | 120 | 0.786867 | 0.806426 | +0.009503 | +1.14 | 148.8 | 0.658 | 1.233 | 1.590 | 1,200 | 0 | 0 |
| `boringssl_high` | 1,800 | 0.017602 | 0.022365 | +0.004755 | +27.19 | 80,481.3 | 67.211 | 123.146 | 128.018 | 18,000 | 0 | 0 |
| `gnutls_full` | 120 | 0.357312 | 0.392104 | +0.011890 | +4.87 | 306.1 | 0.664 | 1.415 | 2.046 | 1,200 | 0 | 0 |
| `gnutls_high` | 1,800 | 0.031995 | 0.040192 | +0.008712 | +27.62 | 44,789.3 | 64.887 | 120.727 | 125.567 | 18,000 | 0 | 0 |
| `go_mixed` | 51 | 0.399603 | 0.405842 | −0.020875 | −5.04 | 125.8 | 0.531 | 56.757 | 56.783 | 510 | 0 | 0 |
| `go_high` | 151 | 1.160606 | 1.488159 | +0.307981 | +25.63 | 101.5 | 0.579 | 74.582 | 84.754 | 1,511 | 0 | 0 |
| `mixed_host` | 4,800 | 0.026447 | 0.040262 | +0.014203 | +55.78 | 119,217.9 | 199.643 | 360.035 | 373.170 | 48,000 | 0 | 0 |
| `container_go` | 101 | 2.378539 | 2.545642 | +0.180628 | +7.63 | 39.7¹ | 53.354 | 130.912 | 144.970 | 1,013 | 0 | 0 |
| `containers_multi` | 4,800 | 0.077920 | 0.089488 | +0.009855 | +12.75 | 53,653.8 | 212.576 | 405.256 | 422.672 | 48,000 | 0 | 0 |

¹ `container_go` throughput is diluted by the deliberate 1.5 s pre-workload
attach delay; use the paired Δ for that row, not the absolute rate.

### 4.1 What the paired results show

- **OpenSSL EC is the clear per-call cost.** 200 key generations cost an extra
  2.36 ms (40.2%) and 2,000 cost an extra 23.54 ms (54.7%). The second result is
  the same operation count as Phase 6A `high_volume_ec`.
- **BoringSSL and GnuTLS dense runs show a consistent double-digit relative
  cost**: +27.2% (4.76 ms) and +27.6% (8.71 ms) over 1,800 events. Their short
  "full" runs have much smaller or noisier deltas (+1.1% and +4.9%).
- **RSA is dominated by key search.** OpenSSL RSA shows a negative median delta
  (−4.5%) and the RSA-heavy Go high run shows a noisy positive +25.6%; in both
  cases multi-second modular exponentiation and run-to-run variance dominate.
  Neither sign is claimed as a speed-up or a regression.
- **Mixed host is the densest host case**: 4,800 events in about 40 ms, 119k
  events/s, with a 14.2 ms (55.8%) paired penalty.
- **Three containers at once** add 9.9 ms (12.8%) for 4,800 events and keep
  every event attributed to its container.
- **Go high shows a large absolute delta** (308 ms for 151 events) while
  `go_mixed` is indistinguishable from baseline. The Go high result is
  dominated by RSA work plus Go adapter processing and has high variance; no
  tight per-event claim is made from it.
- **Container Go overhead** is +181 ms (7.6%) but includes a fixed 1.5 s wait
  in both modes, so the relative figure is not a clean instrumentation cost.

## 5. Resources and scaling

Loader CPU is the host-visible `loader` process delta across the trial, read in
10 ms scheduler ticks. RSS is the same process's `VmRSS`. Workload CPU is the
workload's `getrusage` user+system time.

| workload | events/trial | workload CPU s | loader CPU s | loader RSS kB | workload µs/event | loader µs/event |
|---|---:|---:|---:|---:|---:|---:|
| `openssl_ec` | 600 | 0.007725 | 0.010 | 5,152 | 12.9 | 16.7 |
| `openssl_high` | 6,000 | 0.066523 | 0.070 | 5,188 | 11.1 | 11.7 |
| `boringssl_high` | 1,800 | 0.022367 | 0.030 | 5,622 | 12.4 | 16.7 |
| `gnutls_high` | 1,800 | 0.040123 | 0.045 | 5,250 | 22.3 | 25.0 |
| `mixed_host` | 4,800 | 0.074136 | 0.040 | 5,464 | 15.4 | 8.3 |
| `containers_multi` | 4,800 | 0.070631 | 0.815 | 5,470 | 14.7 | n/a¹ |
| `go_mixed` | 51 | 0.408549 | 0.100 | 21,420 | 8,011 | n/a² |
| `go_high` | 151 | 1.498829 | 0.580 | 21,412 | 9,926 | n/a² |
| `container_go` | 101 | 1.011512 | 3.445 | 34,820 | 10,015 | n/a¹ |

¹ Container lifecycle includes scanning, attach, container start and stop in
the loader CPU delta. Dividing by workload events would describe the harness,
not probe cost. The same applies to `container_go` RSS, which includes the Go
process scan and is about 35 MB.

² Go loader CPU includes executable discovery and Go runtime/probe work; it is
not divided into a per-event figure from 51–151 events. The host Go RSS is
about 21 MB, consistent with the larger mapped Go runtime and symbol tables.

Scaling observations:

- OpenSSL 600 → 6,000 events raises workload CPU 7.7 → 66.5 ms and loader CPU
  10 → 70 ms. Loader RSS stays at about 5.2 MB; per-event loader cost falls from
  16.7 to 11.7 µs because fixed setup is amortized.
- BoringSSL and GnuTLS produce 1,800 events with 17–25 µs of loader CPU per
  event and about 5.3–5.6 MB RSS.
- `mixed_host` has the lowest measured loader CPU per event (8.3 µs) and the
  highest event rate (119k/s), because three producers feed one burst and the
  fixed probe cost is shared.
- The 1 MiB ring buffer (raised from 512 KiB in Phase 4) dropped zero events in
  every agent trial. That is a short-burst result, not an overload guarantee.

## 6. Lifecycle and attachment

| workload | agent start→attach s | stop→exit s | container start s | container stop s |
|---|---:|---:|---:|---:|
| `openssl_ec` | 0.147 | 0.166 | — | — |
| `openssl_rsa` | 0.148 | 0.149 | — | — |
| `openssl_high` | 0.151 | 0.591 | — | — |
| `boringssl_full` | 0.147 | 0.171 | — | — |
| `boringssl_high` | 0.145 | 0.281 | — | — |
| `gnutls_full` | 0.146 | 0.136 | — | — |
| `gnutls_high` | 0.149 | 0.236 | — | — |
| `go_mixed` | 0.149 | 0.241 | — | — |
| `go_high` | 0.147 | 0.258 | — | — |
| `mixed_host` | 0.149 | 0.628 | — | — |
| `container_go` | 0.144 | 0.291 | 0.248 | — |
| `containers_multi` | 0.144 | 0.343 | 0.188 | 1.115 |

- Start-to-attach is stable at **144–151 ms** for every adapter and for the
  three-library mixed case. Attachment setup does not grow with adapter count
  in this sample.
- Stop-to-exit is **136–628 ms**. The longer mixed/high-volume cases include
  draining and log collection; they are not attach failures.
- Container start is **188 ms** for the three-container set (maximum across
  three) and **248 ms** for the Go container. Three-container stop plus removal
  takes **1.115 s**.
- Attachment count is one library object for each single-adapter host run,
  three host library objects for `mixed_host`, and three container-local
  library objects for `containers_multi` (OpenSSL, BoringSSL, GnuTLS), plus the
  separate host OpenSSL copy used to avoid an inode collision. All three
  containers were attributed from observed events:
  `{OpenSSL: 3,000, BoringSSL: 900, GnuTLS: 900}`.
- The agent also attaches to unrelated host Go processes such as
  `metrics-server`; workload event parsing filters on the exact executable path
  so those events are not counted as workload events.

## 7. Coverage and reliability

Across all 120 agent trials, **204,030 events were expected and 204,034 were
observed**: zero lost key-generation events and zero ring-buffer drops. The 4
extra observations are the only count mismatch:

- 4 of 30 Go trials emitted one additional `crypto/ecdsa.GenerateKey` entry
  event (three `container_go` trials and one `go_high` trial). The extra events
  have the same workload PID; a focused 10-pair ID-preserving rerun of the Go
  workloads (`raw/go_event_id_check/`) reproduced the anomaly once
  (`container_go`: 102 events, 102 distinct event IDs, 22 ECDSA entries against
  21 expected, zero drops). That confirms separate event emissions rather than
  a duplicated database row or a replayed delivery, but it does not establish
  whether the probe fired twice or the function ran an extra time. The cause
  remains an open reliability question and is recorded rather than hidden.
- No negative observation latencies occurred in 204,034 parsed events. The
  maximum observed latency was 510.8 ms in the 6,000-event OpenSSL burst.
- Per-workload latency is dominated by burst size: spread-out RSA/Go events
  have sub-millisecond medians, while the 6,000-event OpenSSL burst has a
  227 ms median and 426 ms p95. This is log-delivery latency, not probe
  duration.

All agent trials reported `ringbuf_drops=0`. Kernel-emitted counters are not
used as the loss denominator because the Go adapter's counters also include
unrelated host Go processes; workload loss is computed from the exact expected
event count and the parsed workload events.

## 8. Bridge, dashboard and recovery

### 8.1 Bridge replay

| mode | trials | median replay s | throughput events/s | loss | dashboard CPU s | dashboard RSS kB |
|---|---:|---:|---:|---:|---:|---:|
| baseline | 10 | 24.517 | 81.6 | 0 | 5.090 | 36,692 |
| agent | 10 | 24.882 | 80.4 | 0 | 5.115 | 36,648 |

The paired median elapsed change is +1.48% and the paired median throughput
change is −1.45%. The replay uses a static file and the agent is not in the
HTTP/SQLite path; the sign and size are consistent with run-to-run noise. No
agent effect is claimed.

Phase 6A measured about 20.2 s / 99 events/s for 2,000 v1.1 events. Phase 6B
uses v1.2 events with the Phase 4/5 columns and the current risk/assessment
path, so **the 24.5 s result is not a like-for-like regression comparison**.
The relevant within-phase fact is that baseline and agent are statistically
indistinguishable.

### 8.2 High-volume replay

| trials | events/trial | median s | throughput | loss | DB bytes | dashboard CPU s | RSS kB |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 5 | 5,000 | 60.719 | 82.3 events/s | 0 | 34,349,056 | 12.62 | 36,828 |

Throughput is flat from 2,000 to 5,000 events (81–82 events/s), so the SQLite
path is linear at this size. It remains the bottleneck relative to the agent's
observed 90k–119k events/s burst rate.

### 8.3 Direct ingest

| set | posts | rows | loss | p50 ms | p95 ms | p99 ms | max ms |
|---|---:|---:|---:|---:|---:|---:|---:|
| full run | 500 | 500 | 0 | 11.966 | 38.824 | 51.628 | 67.056 |
| first 300 (Phase 6A comparison) | 300 | 300 | 0 | 11.675 | 13.243 | 14.314 | 15.343 |

The first 300 posts are comparable in count to Phase 6A's 300. They are slower
than Phase 6A's 8.866 ms p50 / 10.894 ms p95, but the current event is v1.2 with
more fields and the current dashboard runs the Phase 4/5 risk/assessment path.
The full-run tail begins at post 458, where a SQLite checkpoint raises latency;
this is a storage event, not a validation failure.

### 8.4 SSE delivery

- Slow client: 300/300 events delivered, SQLite 300/300, p50 12.98 ms, p95
  15.27 ms, zero errors.
- Burst client: 3,000/3,000 events delivered, SQLite 3,000/3,000, zero
  delivery loss at a producer rate of about 192 posts/s.
- The burst producer never exceeded the SSE consumer's drain rate, so the
  bounded 100-event per-client queue was not saturated. The measurement
  therefore validates delivery at this rate; it does not demonstrate the
  queue's drop behavior or claim that drops cannot occur.

### 8.5 Interruption and spool recovery

Three trials, 2,000 events each:

| trial | spooled | spool bytes | offline s | offline errors | recovery s | recovery ev/s | recovered rows | remaining spool | loss |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 2,000 | 1,644,667 | 9.797 | 2,000 | 24.475 | 81.7 | 2,000 | 0 | 0 |
| 2 | 2,000 | 1,644,667 | 10.103 | 2,000 | 25.809 | 77.5 | 2,000 | 0 | 0 |
| 3 | 2,000 | 1,644,667 | 10.094 | 2,000 | 24.669 | 81.1 | 2,000 | 0 | 0 |

The dead dashboard produced one delivery error per event while the bridge
spooled them; after restart the empty replay drained the spool into SQLite with
zero remaining files and zero loss. Spool usage is about 822 bytes/event.

## 9. Correlation

### 9.1 Controlled fixture

The Phase 3 controlled fixture with ground truth produced:

- wall **101.68 ms**, reported processing **1.77 ms**
- 6 matched pairs, precision **0.900**, recall **1.000**
- drift remains the same shape as Phase 3 (`MATCHED=6`, plus the controlled
  mismatch cases); Phase 6B did not change correlation logic.

### 9.2 Synthetic scaling

| components | events | wall ms | processing ms | CPU s | RSS kB | matched |
|---:|---:|---:|---:|---:|---:|---:|
| 1 | 3 | 92.19 | 0.72 | 0.090 | 30,624 | 1 |
| 10 | 30 | 98.09 | 4.20 | 0.097 | 30,664 | 10 |
| 50 | 150 | 122.51 | 19.85 | 0.121 | 31,984 | 50 |
| 200 | 600 | 274.86 | 79.47 | 0.273 | 37,992 | 200 |

Processing time scales roughly linearly with event count (0.72 ms at 3 events
to 79.5 ms at 600). Wall time includes Python startup and stays near 90 ms for
the smallest cases, then grows with the actual matching work. Every generated
case matched all components with no false matches.

### 9.3 Real Phase 6B events

| records | wall ms | processing ms | CPU s | RSS kB | matched | findings |
|---:|---:|---:|---:|---:|---:|---:|
| 600 | 165.28 | 71.66 | 0.164 | 38,008 | 1 | 1 |

The real-event inventory deliberately contains one component, using only the
library path observed in those events. The result is one honest match and one
finding; no identity is inferred from a path that was not observed. Correlation
processing time on 600 real events is comparable to the 600-event synthetic
case (71.7 ms vs 79.5 ms).

## 10. Comparison with Phase 6A

Only these Phase 6A rows have the same operation shape and are compared:

| workload | Phase 6A baseline s | Phase 6A agent s | Phase 6A Δ s | Phase 6A overhead | Phase 6B baseline s | Phase 6B agent s | Phase 6B Δ s | Phase 6B overhead |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 200 × EC P-256 (`ec_p256` / `openssl_ec`) | 0.005427 | 0.006825 | +0.001301 | +24.37% | 0.005377 | 0.007721 | +0.002359 | +40.22% |
| 2,000 × EC P-256 (`high_volume_ec` / `openssl_high`) | 0.041966 | 0.062931 | +0.020931 | +49.85% | 0.042708 | 0.066579 | +0.023537 | +54.66% |
| 20 × RSA-2048 (`rsa2048` / `openssl_rsa`) | 2.707595 | 2.674995 | −0.088081 | −3.02% | 2.913543 | 2.819519 | −0.137332 | −4.50% |

The 2,000-key case is close: baseline is within 1.8%, agent within 5.8%,
paired delta within 12%, and observation p95 within 3.5% (426 ms vs 441 ms).
The 200-key case shows a larger absolute delta in Phase 6B (2.36 ms vs
1.30 ms), but the workload is very short and the Phase 6B paired standard
deviation is 16%; the difference is not treated as a proven regression. RSA is
noise in both phases and the negative medians are not claimed as speed-ups.

Not directly comparable, and therefore not presented as improvements or
regressions:

- Bridge replay: v1.1 vs v1.2 events and an earlier dashboard, 20.2 s vs
  24.5 s.
- Direct POST: 300 v1.1 events vs 500/300 v1.2 events with risk assessment,
  8.87 ms vs 11.68 ms p50.
- BoringSSL, GnuTLS, Go, multi-library and multi-container: no Phase 6A
  counterpart.
- Any absolute throughput figure from a different burst size or host state.

## 11. Interpretation

- The Phase 4 multi-library path is functionally complete for the tested
  adapters: every expected key-generation event was observed across 120 agent
  trials and 204,030 expected events, with zero ring-buffer drops and zero
  loss.
- Multi-library attachment is not multiplicative in setup time in this sample:
  the three-library host and three-container cases attach in the same
  ~145 ms window as a single adapter. The cost appears in per-event work and,
  for containers, in lifecycle CPU/RSS.
- Per-event cost is visible and workload-dependent. Dense OpenSSL EC costs
  about 12–17 µs of loader CPU per event; mixed host is about 8 µs; GnuTLS is
  about 25 µs. RSA hides the probe cost in modular exponentiation.
- The agent handles three simultaneous containers with exact attribution and
  zero loss. Container lifecycle is the dominant resource cost in those runs,
  not per-event delivery.
- The bridge/dashboard path remains the end-to-end bottleneck at about
  81–82 events/s. It is independent of whether the agent is running. Recovery
  from a dead dashboard is complete and lossless for 2,000 spooled events.
- Correlation remains cheap relative to ingress: 600 events process in about
  72–79 ms with a 38 MB peak RSS, and generated scaling is linear.
- The only unexplained count anomaly is a rare extra Go ECDSA entry event. It
  is an overcount, not loss, and is kept in the raw data.

## 12. Limitations and threats to validity

- Single VM, 6 logical CPUs, laptop-class frequency scaling. An early pass was
  about 2× slower in both modes; only the stable re-run is retained. Absolute
  numbers remain sensitive to host state, so paired deltas are the primary
  result.
- Ten pairs are enough to show large effects but not tight confidence intervals
  on noisy RSA/Go workloads. Standard deviations are in `raw/analysis.json`.
- The loader CPU counter advances in 10 ms ticks. Short trials therefore have
  coarse loader CPU, and per-event loader CPU is only shown for runs with at
  least 500 events and no container lifecycle.
- Observation latency is Docker log delivery, not eBPF program duration.
- Ring-buffer drops are counted by the loader (`ringbuf_drops`) and were zero in
  every agent trial; workload loss is still checked against exact expected
  event counts because the Go adapter's counters also include unrelated host Go
  processes.
- The extra Go ECDSA event anomaly is not root-caused.
- Container Go includes a fixed 1.5 s attach delay; its absolute throughput is
  not comparable with host runs.
- The SSE burst did not exceed the consumer drain rate, so bounded-queue drops
  were not exercised.
- The dashboard is the Flask development server; its ~82 events/s is a property
  of this implementation, not a production capacity claim.
- Disk was 93% used. Per-trial SQLite and spool files were deleted after
  counting; only compact CSV/JSON artifacts are retained. `event_latencies.csv`
  is 33 MB and is intentionally kept as raw evidence.

## 13. Phase boundary

Phase 6B stops here. No loader or dashboard optimization, no correlation logic
change, and no later-phase work is included. The workload harness, raw CSVs,
analysis scripts and this document are the deliverables.

## 14. Pre-Phase 7 audit addendum

This addendum records measurements made after Phase 6B. It does not change the
Phase 6B numbers above; it explains two of them and records the fixes that
remove the underlying defects.

### 14.1 Correlation 0.900 versus Phase 3 1.00

The matcher and fixtures are the same. The only difference is the monitoring
window:

- Phase 6B called `correlation.py` without `--window-start-ns/--window-end-ns`,
  so the window source is `observed_events` and expands to the data:
  `[500, 2000]`, 14 records selected, 10 predicted pairs.
- Phase 3's `tests/phase3/evaluate.py` passes an explicit `[1000, 2000]`, so
  the record at `timestamp_monotonic_ns = 500` is excluded as
  `before_window`: 13 records selected, 9 predicted pairs.

The extra Phase 6B pair is `static-rsa-pod-k -> obs-pod-k-outside`, a genuine
key generation that happened before the declared monitoring window and is
therefore labelled `STATIC_ONLY` in the ground truth. It is a true identity
match but an out-of-window observation. Hence:

```
precision = TP / (TP + FP) = 9 / 10 = 0.900   (Phase 6B, observed window)
precision = TP / (TP + FP) = 9 /  9 = 1.000   (Phase 3, explicit window)
recall    = TP / (TP + FN) = 9 /  9 = 1.000   (both)
```

This is an evaluation-window difference, not a rule regression. A comparable
number requires pinning the window. The stricter, conservative value for an
auto-expanded observed window is **0.900**.

### 14.2 `container_go` 1013 observed versus 1010 expected

The coverage table above reports zero loss because it clamps negative loss.
The retained run actually observed **1013** events for 1010 expected, and three
agent trials (orders 201, 208, 209) reported 102 instead of 101. The focused
`raw/go_event_id_check` run reproduced the same +1 in trial 44 (10 trials, one
at 102). The extra event was a second `crypto/ecdsa.GenerateKey` entry caused
by `runtime.morestack` replaying the function prologue after stack growth; the
initial ECDSA call is the only one that grows the stack. It was real kernel
activity but one logical key generation.

The Go adapter now attaches its uprobe after the verified stack-guard prologue,
so the failing first pass (which branches away) never reaches the probe and the
replayed pass reaches it once. Re-measurement produced 101/101 in every trial:
30 focused trials, the 10-trial `benchmarks/prephase7` harness and 3 traceable
`container_go` trials. No event was suppressed; only the probe offset changed,
and it falls back to the entry offset when the instruction pattern is absent.

