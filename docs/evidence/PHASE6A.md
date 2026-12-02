# Phase 6A — Baseline performance and reliability

Status: measured on the validated Phase 3 core. This phase establishes a
reproducible baseline only. It does not tune, optimize or redesign the agent,
and it does not start any later phase.

- Branch base: `phase3-correlation` at `e4cdbb9`
- Harness: `benchmarks/phase6a/`
- Raw artifacts: `benchmarks/phase6a/raw/`
- Machine-readable analysis: `benchmarks/phase6a/raw/analysis.json`
- Agent under test: the repository's CO-RE loader (`core-agent/loader`), run as
  the real privileged `qfense-agent` DaemonSet pod

## 1. Scope

The phase answers four questions with measurements rather than assumptions:

1. What does the always-on agent cost a workload that performs cryptographic
   operations (elapsed time, CPU, memory)?
2. Does the agent lose events, and how quickly are events observed?
3. What throughput can the bridge and dashboard/SQLite path sustain?
4. Which observations are actually available for TLS handshakes?

The harness compares the same workload with the agent removed from the node
(`baseline`) and with the validated agent running (`agent`). Every practical
workload receives one warm-up per mode and ten recorded pairs.

Deliberately out of scope: multi-node clusters, production web servers,
long-duration soak tests, kernel variants, and any claim that a single RSA
measurement represents TLS overhead.

## 2. Environment

Captured automatically in `raw/environment.json`.

| Item | Value |
|---|---|
| Host | WSL2 VM (`systemd-detect-virt` → `microsoft`), hostname `qfense` |
| OS | Ubuntu 22.04.5 LTS (Jammy) |
| Kernel | `5.15.0-203-generic` x86_64 |
| CPU | 12th Gen Intel Core i5-1235U, 6 logical CPUs exposed |
| Memory | 1,942,768 kB (~1.85 GiB) |
| OpenSSL | 3.0.2 (library and CLI), AES-NI and SHA-NI present |
| Kubernetes | K3s `v1.37.2+k3s1`, containerd `2.3.7-k3s1` |
| cgroup | v2 |
| Compiler | gcc 11.4.0 |
| Python | 3.10.12 |
| Disk | ~2.9–3.1 GB free during the runs |

The agent pod is privileged, mounts the host library and `/proc`, and uses
`hostPID: true`. The agent binary used in `agent` trials is built from this
repository's `core-agent/loader` into `qfense-bench-agent:v1`, because the
released `qfense-core:v1` image predates the Phase 2 container-local library
discovery path. The workload image `qfense-bench:v1` is built from
`qfense-core:v1` plus the benchmark binary.

## 3. Harness design

For each workload and pair, the order of `baseline` and `agent` is randomized
with a recorded seed (`20261129`). One warm-up per mode is executed and is not
recorded. The DaemonSet `scale` subresource returns HTTP 404 on this K3s
version, so the baseline is produced by patching the DaemonSet with
`nodeSelector: {qfense-bench: off}`, waiting until no agent pod remains, and
then removing the patch for the agent trial.

The harness waits for an explicit `[attach]` record in the agent log before the
first workload on a fresh pod, and for a container-local (`host=0`) record
before container workloads. Without this wait a trial can silently observe zero
events because the loader has not attached its uprobes yet.

The workload binary (`bench_workload.c`) performs all operations in one process
and reports its own `CLOCK_MONOTONIC` elapsed time, `getrusage` CPU time and
peak RSS. Process startup is excluded. One key generation emits exactly three
events (`Context Created`, `Keygen Started`, `Keygen Success`), which makes the
expected event count exact.

Agent CPU and RSS are read from the host-visible loader process
(`pgrep -x loader`, then `/proc/<pid>/stat` and `/proc/<pid>/status`) because
`hostPID: true` exposes the container process in the host PID namespace.
Reading `/proc` directly avoids a `kubectl exec` round trip inside the
measurement window.

Bridge and dashboard measurements replay a fixed NDJSON file through the real
`bridge.py --log-file` path into the real Flask dashboard and SQLite store. A
separate sequential POST loop measures per-request HTTP + validation + SQLite
latency. The event file is static, so the agent is not in the ingestion path;
paired agent-off/agent-on replay is still reported to show that.

### Workload configuration

| workload | placement | parameters | expected events/trial |
|---|---|---|---:|
| `rsa2048` | host process | 20 × RSA-2048 `EVP_PKEY_generate` | 60 |
| `ec_p256` | host process | 200 × EC P-256 (`prime256v1`) | 600 |
| `openssl_sha256` | host process | 200 × SHA-256 over 1 MiB | 0 |
| `concurrent_rsa` | 4 host processes | 4 × 10 RSA-2048 key generations | 120 |
| `high_volume_ec` | host process | 2,000 × EC P-256 | 6,000 |
| `container_rsa` | pod | 20 × RSA-2048 | 60 |
| `tls_handshake` | host | 20 × TLS 1.3 handshakes over loopback | not fixed |
| `bridge_replay` | local | 2,000 synthetic v1.1 events | 2,000 |

The compiled workload is a single C process linked against the host
`libcrypto.so.3`; the container workload runs the same binary in a pod built
from `qfense-core:v1`. The TLS workload uses the host OpenSSL 3.0.2 CLI.

## 4. Measurement definitions

- **Elapsed** — workload-reported monotonic time, or harness wall time around
  the bridge replay.
- **Event latency** — kubelet log timestamp minus
  `(estimated boot wall clock + event.timestamp_monotonic_ns)`. The boot wall
  clock is sampled immediately before and after the workload and averaged.
- **Event loss** — `expected − observed` for key-generation workloads. Baseline
  rows report no loss: without instrumentation the value is undefined, not
  100%. TLS has no fixed event count and reports observed events only.
- **Event throughput** — observed events divided by workload elapsed time. This
  is not a pipeline capacity number; the bridge replay and high-volume
  workload are the capacity indicators.
- **Paired overhead** — `(agent − baseline)` for the same pair, reported both in
  seconds and as a percentage of the baseline trial.

## 5. Reproduction

```bash
cd benchmarks/phase6a
KUBECONFIG=/home/abdullah/.kube/config ./run_all.sh
```

The script builds the workload and agent image, imports them into the K3s
containerd store, captures the environment, runs ten pairs per workload, runs
ten bridge pairs plus the direct-POST latency measurement, and writes
`raw/analysis.json` and `raw/summary.md`. Individual stages are documented in
`benchmarks/phase6a/README.md`.

## 6. Workload results

All rows below come from `raw/trials.csv`; each workload has ten recorded pairs
per mode plus one unrecorded warm-up per mode. Pair order is recorded in
`raw/trials.csv` (`trial_order`, `pair`, `position_in_pair`) and was randomized
with seed `20261129`. The recorded workload run was
`2026-11-29T20:16:57Z`–`20:33:37Z`; the bridge run was
`2026-11-29T20:06:49Z`–`20:15:46Z`.

### 6.1 Elapsed time

| workload | mode | trials | median s | mean s | stdev s | p95 s |
|---|---|---:|---:|---:|---:|---:|
| concurrent_rsa | baseline | 10 | 2.176573 | 2.211269 | 0.189644 | 2.467666 |
| concurrent_rsa | agent | 10 | 2.173254 | 2.275334 | 0.412235 | 2.979928 |
| container_rsa | baseline | 10 | 2.562530 | 2.612522 | 0.206473 | 2.925873 |
| container_rsa | agent | 10 | 2.736899 | 2.795212 | 0.373989 | 3.240136 |
| ec_p256 | baseline | 10 | 0.005427 | 0.005536 | 0.000282 | 0.005957 |
| ec_p256 | agent | 10 | 0.006825 | 0.006934 | 0.000396 | 0.007588 |
| high_volume_ec | baseline | 10 | 0.041966 | 0.042095 | 0.000594 | 0.042881 |
| high_volume_ec | agent | 10 | 0.062931 | 0.062771 | 0.001210 | 0.064220 |
| openssl_sha256 | baseline | 10 | 0.106495 | 0.108921 | 0.005972 | 0.119939 |
| openssl_sha256 | agent | 10 | 0.108961 | 0.111312 | 0.009248 | 0.125665 |
| rsa2048 | baseline | 10 | 2.707595 | 2.816693 | 0.411338 | 3.458621 |
| rsa2048 | agent | 10 | 2.674995 | 2.676107 | 0.375755 | 3.206990 |
| tls_handshake | baseline | 10 | 0.160119 | 0.159566 | 0.001509 | 0.161212 |
| tls_handshake | agent | 10 | 0.157852 | 0.158111 | 0.001920 | 0.160843 |

### 6.2 Paired overhead

| workload | pairs | median delta s | median overhead % | p95 overhead % | overhead stdev % |
|---|---:|---:|---:|---:|---:|
| concurrent_rsa | 10 | 0.038302 | 1.813 | 36.875 | 21.51 |
| container_rsa | 10 | 0.149801 | 5.618 | 32.661 | 16.41 |
| ec_p256 | 10 | 0.001301 | 24.372 | 37.878 | 8.81 |
| high_volume_ec | 10 | 0.020931 | 49.847 | 54.792 | 4.38 |
| openssl_sha256 | 10 | 0.002091 | 1.958 | 7.606 | 3.73 |
| rsa2048 | 10 | −0.088081 | −3.019 | 12.220 | 13.44 |
| tls_handshake | 10 | −0.002024 | −1.263 | 2.091 | 1.84 |

Two workloads show a clear, low-variance cost:

- **EC P-256**, 1.301 ms median delta over 200 key generations (≈6.5 µs per
  keygen, ≈2.2 µs per emitted event). The paired overhead is +24.4% with 8.8%
  standard deviation.
- **High-volume EC**, 20.931 ms median delta over 2,000 key generations
  (≈10.5 µs per keygen, ≈3.5 µs per emitted event). The paired overhead is
  +49.8% with 4.4% standard deviation.

The relative cost is much larger for EC than for RSA because RSA-2048 key
generation spends most of its time in modular exponentiation, while the probe
cost is per function call and per emitted event. RSA, concurrent RSA, container
RSA, SHA-256 and TLS all have paired deltas whose sign or magnitude is comparable
to their between-trial standard deviation, so **no overhead is claimed for
those workloads from this sample**. The negative medians (RSA, TLS) are noise,
not evidence that the agent accelerates work.

### 6.3 CPU and memory

Workload CPU is the `getrusage` user+system time reported by the workloads
(concurrent RSA sums four processes). Agent CPU is the host-visible loader
process delta across the workload window; the kernel's 10 ms tick makes short
workloads coarse.

| workload | baseline workload CPU s | agent workload CPU s | agent loader CPU s | loader RSS kB |
|---|---:|---:|---:|---:|
| concurrent_rsa | 7.6369 | 8.0881 | 0.030 | 4018 |
| container_rsa | 2.5621 | 2.7367 | 0.015 | 4104 |
| ec_p256 | 0.0054 | 0.0068 | 0.010 | 4000 |
| high_volume_ec | 0.0420 | 0.0629 | 0.060 | 4070 |
| openssl_sha256 | 0.1065 | 0.1089 | 0.000 | 3994 |
| rsa2048 | 2.7075 | 2.6749 | 0.015 | 4006 |
| tls_handshake | 0.1124 | 0.1208 | 0.010 | 4108 |

The high-volume workload is the only one where both sides of the cost are
measured with enough resolution: 20.9 ms of extra workload CPU plus 60 ms of
loader CPU per 6,000 events, i.e. about **13.5 µs of combined CPU per emitted
event** (≈81 ms per 2,000 key generations). Loader RSS stayed at roughly
4.0–4.1 MB across every workload and did not grow with event volume.

For the short workloads, a loader delta of 0.01 s is a single scheduler tick and
should not be divided by the event count.

### 6.4 Coverage, throughput and latency

Across the ten agent trials, 68,400 key-generation events were expected from the
five key-generation workloads and 68,400 were observed. A further 1,600
key-generation events were observed during the TLS workload, for 70,000 events
in total.

| workload | expected | observed | loss | loss % | median throughput events/s |
|---|---:|---:|---:|---:|---:|
| concurrent_rsa | 1200 | 1200 | 0 | 0.000 | 55.2 |
| container_rsa | 600 | 600 | 0 | 0.000 | 22.0 |
| ec_p256 | 6000 | 6000 | 0 | 0.000 | 87,916 |
| high_volume_ec | 60000 | 60000 | 0 | 0.000 | 95,350 |
| openssl_sha256 | 0 | 0 | 0 | 0.000 | 0 |
| rsa2048 | 600 | 600 | 0 | 0.000 | 22.4 |
| tls_handshake | n/a | 1600 | n/a | n/a | 1,014 |

Per-event processing latency (same events, measured at the kubelet log):

| workload | events | mean ms | stdev ms | p50 ms | p95 ms | p99 ms | max ms |
|---|---:|---:|---:|---:|---:|---:|---:|
| concurrent_rsa | 1200 | 0.830 | 1.521 | 0.590 | 0.847 | 10.629 | 12.664 |
| container_rsa | 600 | 0.586 | 0.452 | 0.544 | 0.798 | 1.392 | 6.630 |
| ec_p256 | 6000 | 22.715 | 13.249 | 22.361 | 43.589 | 46.044 | 48.382 |
| high_volume_ec | 60000 | 233.945 | 133.479 | 234.967 | 440.725 | 460.389 | 477.074 |
| openssl_sha256 | 0 | n/a | n/a | n/a | n/a | n/a | n/a |
| rsa2048 | 600 | 0.467 | 0.136 | 0.444 | 0.650 | 0.878 | 2.150 |
| tls_handshake | 1600 | 0.464 | 0.194 | 0.422 | 0.837 | 1.178 | 1.564 |

`openssl_sha256` produced exactly zero events, confirming that a non-keygen
OpenSSL workload does not create false key-generation observations.

Event throughput for the high-volume agent trials was 6,000 events / 0.0629 s ≈
**95,400 events/s**, with no loss. For comparison, RSA emits 60 events over
2.7 s (≈22 events/s) and the container workload 60 events over 2.7 s. These are
workload-relative rates, not pipeline capacity limits.

Measured latency is dominated by burst size and log delivery. Spread-out events
(RSA, container, TLS) have sub-millisecond median latency. A 600-event burst has
a 22 ms median, and a 6,000-event burst has a 235 ms median with a 440 ms p95.
There were zero negative latencies in 70,000 events, which is consistent with
the boot wall-clock estimate used for the subtraction. This is observation
latency at the kubelet log, not the duration of the eBPF program; it should not
be read as cryptographic-operation latency.

### 6.5 High-volume behavior

Ten high-volume trials emitted 60,000 events in total (6,000 per trial) with no
detected loss, despite the agent's 512 KiB ring buffer. Each trial produced its
6,000 events over about 63 ms and the loader consumed them concurrently, so the
buffer did not have to hold the whole burst. This is a positive single-node
short-burst result; it is not evidence that the agent survives a sustained
overload, and ring-buffer drops remain silent when they do occur.

### 6.6 TLS observability

The TLS workload performs 20 TLS 1.3 handshakes over loopback per trial. Each
trial produced 160 key-generation events, all X25519: 40 `Context Created`, 60
`Keygen Started` and 60 `Keygen Success`. The ratio was identical in all ten
trials, so this is a systematic code-path difference rather than random loss:
`EVP_PKEY_generate` is observed for every generated key, but not every key's
context is created through the instrumented `EVP_PKEY_CTX_new_from_name`. The
exact internal OpenSSL path was not investigated further, and the missing
contexts are not claimed to be a defect.

Consequences, stated explicitly:

- QFense observes ephemeral key generation during a TLS 1.3 handshake.
- QFense has **no handshake event**: it cannot report handshake success, failure,
  negotiated cipher suite or handshake duration.
- No TLS-overhead claim is made. The timing comparison in this document is
  handshake wall time with and without the agent, nothing more.



## 7. Bridge and dashboard ingestion

Ten pairs of 2,000-event replays were recorded after one warm-up per mode. Every
replay persisted all 2,000 rows (`event_loss = 0`) with no parse, schema or
delivery errors.

| mode | trials | median replay s | median throughput events/s | median loss |
|---|---:|---:|---:|---:|
| baseline | 10 | 20.223 | 98.9 | 0 |
| agent | 10 | 19.732 | 101.4 | 0 |

The mode medians differ by 2.5%, but the paired median throughput change is
0.09% over the ten pairs, and the unpaired replay-time standard deviations
(0.92 s baseline, 1.33 s agent) are much larger than either figure. The replay
consumes a static file and both modes send identical bytes, so no agent effect
is claimed; the ingestion path is independent of the agent. The dashboard used
about 4.0 s of CPU per 20 s replay.

Sequential direct ingest of 300 valid v1.1 events into a fresh database:

| posts | rows | loss | median | mean | stdev | p95 | p99 | max | throughput |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 300 | 300 | 0 | 8.866 ms | 8.922 ms | 1.154 ms | 10.894 ms | 12.391 ms | 15.260 ms | 112.1 posts/s |

This is the development Flask server plus SQLite as shipped, and the bridge
forwards sequentially, so the result is a baseline for this implementation, not
a production capacity claim. The agent can emit events far faster than the
bridge can deliver them (see the high-volume workload), which is the relevant
backpressure fact for later phases.

## 8. Interpretation

- The always-on cost is workload-dependent. RSA-2048 key generation is
  dominated by modular exponentiation, so probe overhead is invisible in the
  noise. Fast operations (EC P-256) and dense event bursts show a clear
  relative cost because the probe work is per call and per event, not per
  second.
- Coverage was complete for every key-generation workload, including 60,000
  events in the high-volume workload. The 512 KiB ring buffer did not drop
  events at the observed rate. This is a single-node, short-burst result and
  must not be read as an overload guarantee.
- Measured event latency is dominated by burst size and log delivery, not by
  the eBPF probe itself. The same agent shows sub-millisecond median latency for
  spread-out events and hundreds of milliseconds for a 6,000-event burst.
- TLS handshakes do produce key-generation events (ephemeral X25519 keys), but
  QFense has no handshake-completion event, and some internal contexts are
  created through an uninstrumented constructor.
  The TLS workload therefore reports handshake time and observed keygen events
  only. No claim is made that QFense measures TLS overhead, handshake success
  or negotiated cipher suites.
- The bridge/dashboard path is the throughput bottleneck: about 100 events/s
  versus the agent's observed ~100k events/s burst. This is a measurement of
  the current sequential HTTP-forwarding implementation.

## 9. Limitations and threats to validity

- Single WSL2 VM, 6 logical CPUs, ~1.9 GiB RAM. CPU frequency scaling, WSL2
  scheduling and noisy neighbours are not controlled.
- RSA key generation is inherently variable (prime search), so RSA standard
  deviations are large and small percentage differences are not meaningful.
- The loader CPU counter read from `/proc` advances in 10 ms scheduler ticks, so
  per-trial agent CPU is coarse for short workloads. Workload `getrusage` CPU is
  microsecond-resolution. Per-event agent cost is derived from the high-volume
  workload where thousands of ticks accumulate.
- Event latency is measured at kubelet log collection. It includes the loader's
  stdout write and container-runtime log handling, so it is an observation
  latency, not the duration of the eBPF program.
- Ring-buffer drops are silent in the current agent. Loss is inferred from the
  exact expected key-generation event count; unrelated event types cannot be
  audited this way.
- Ten pairs give a usable baseline but are not enough for tight confidence
  intervals on noisy workloads. Standard deviations are reported so this is
  visible.
- The benchmark agent image is built from the working tree, not from a tagged
  release. Its provenance is the repository commit recorded in
  `raw/environment.json` (`benchmark_commit`) and the image list in
  `raw/environment.json` (`docker_images`).
- The TLS workload uses the host `openssl` CLI over loopback. It excludes
  certificate generation but includes process startup of each client, because
  each handshake is a separate `openssl s_client` invocation.
- Disk space was checked before the runs (~2.9 GB free). Raw CSVs are retained;
  per-trial SQLite files and the synthetic NDJSON input are reproducible and
  excluded from version control by `.gitignore`.

## 10. Phase boundary

Phase 6A stops here. No optimization, no agent change, and no later-phase work
is included. The measurements, scripts, raw CSVs and this document are the
deliverables.
