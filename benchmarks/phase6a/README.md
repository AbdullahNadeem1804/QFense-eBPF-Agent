# Phase 6A: baseline performance and reliability

This directory contains the reproducible baseline harness for the validated
QFense core. It measures the cost of running the real CO-RE agent and the
coverage, latency, throughput and loss characteristics of its event pipeline.
It does not tune, optimize or redesign anything.

## What is compared

Each workload is run twice with identical arguments:

| mode | agent state |
|---|---|
| `baseline` | the `qfense-agent` DaemonSet is removed from the node with `nodeSelector: {qfense-bench: off}` |
| `agent` | the validated loader runs as the real privileged DaemonSet pod |

The DaemonSet `scale` subresource returns HTTP 404 on this K3s version, so the
node-selector patch is the supported way to take the agent off the node. The
patch is removed afterwards and the original image is restored.

Every trial records its own order (`trial_order`, `pair`, `position_in_pair`).
Pair order is randomized with a recorded seed. One warm-up run per mode is
executed before the recorded pairs and is not included in the statistics.

## Workloads

| name | kind | payload | expected QFense events |
|---|---|---|---|
| `rsa2048` | host | 20 × RSA-2048 key generation | 60 |
| `ec_p256` | host | 200 × EC P-256 key generation | 600 |
| `openssl_sha256` | host | 200 × SHA-256 over 1 MiB | 0 |
| `concurrent_rsa` | host | 4 processes × 10 RSA-2048 key generations | 120 |
| `high_volume_ec` | host | 2000 × EC P-256 key generations | 6000 |
| `container_rsa` | container | 20 × RSA-2048 key generation in a pod | 60 |
| `tls_handshake` | host | 20 × TLS 1.3 handshakes | not fixed |
| `bridge_replay` | local | 2000 synthetic v1.1 events through `bridge.py` | 2000 |

`bench_workload.c` performs its operations in one process and reports its own
`CLOCK_MONOTONIC` elapsed time, `getrusage` CPU time and peak RSS. Process
startup is therefore outside the timed region.

`bridge_replay` measures the bridge and dashboard/DB ingestion path, not the
agent. It is still run in paired agent-off/agent-on modes to demonstrate that
the always-on agent does not perturb that independent path.

## Definitions

- **Elapsed**: the workload's own monotonic elapsed time (host and container
  workloads) or the harness wall clock around the bridge process.
- **Event latency**: kubelet log timestamp minus
  `(estimated boot wall clock + event.timestamp_monotonic_ns)`. The boot wall
  clock is sampled immediately before and after each workload and averaged.
- **Event loss**: `expected - observed` for key-generation workloads, where the
  expected count is exact because the loader emits three events per key
  generation. Baseline rows do not report loss: without instrumentation the
  value is undefined, not 100%.
- **Event throughput**: observed events divided by workload elapsed time. For
  bridge replay it is events divided by replay wall time.
- **Agent CPU and RSS**: read from the host-visible loader process
  (`pgrep -x loader`, then `/proc/<pid>/stat` and `/proc/<pid>/status`) because
  the DaemonSet runs with `hostPID: true`. Reading `/proc` directly avoids a
  `kubectl exec` round trip inside the measurement window.

## Reproduce

```bash
cd benchmarks/phase6a
KUBECONFIG=/home/abdullah/.kube/config ./run_all.sh
```

Individual stages:

```bash
gcc -O2 -Wall -o bench-workload bench_workload.c /lib/x86_64-linux-gnu/libcrypto.so.3
make -C ../../core-agent loader
python3 collect_env.py
python3 run_bench.py --trials 10
python3 bench_bridge.py --trials 10 --events 2000 --posts 300
python3 analyze.py
```

Raw results are written to `raw/`:

- `raw/trials.csv` — one row per paired trial
- `raw/event_latencies.csv` — one row per collected event
- `raw/run.json` — configuration, seed and timestamps
- `raw/environment.json` — VM, kernel, CPU, OpenSSL and Kubernetes details
- `raw/bridge/trials.csv`, `raw/bridge/direct_posts.csv`,
  `raw/bridge/direct_summary.json`
- `raw/analysis.json`, `raw/summary.md`

## Agent readiness

The loader scans `/proc` for `libcrypto` and attaches uprobes after the pod is
already `Running`. The harness waits for an explicit `[attach]` log record
before the first workload on a freshly created pod, and for a container-local
(`host=0`) record before container workloads. Without that wait a trial can
silently observe zero events.

## Limitations

- Single-node K3s VM with 6 vCPUs and ~1.9 GiB RAM. Results do not generalize to
  multi-node clusters or different CPUs.
- Kubelet log timestamps are the observation point. The latency includes the
  loader's stdout write and the container runtime's log collection, not only
  the eBPF probe.
- TLS handshakes are not a first-class QFense observation. The TLS workload
  reports handshake time and whatever key-generation events OpenSSL happens to
  emit; it makes no handshake-success or cipher-suite claim.
- Ring-buffer drops are silent in the current agent. Loss is inferred from the
  exact expected key-generation event count.
- The bridge and dashboard use the development Flask server and SQLite, as
  shipped. Their numbers are not production-capacity claims.
- Event latency includes kubelet log delivery, so dense bursts queue behind the
  logger and show much higher measured latency than spread-out events with the
  same total count. It is an observation latency, not per-event probe cost.
