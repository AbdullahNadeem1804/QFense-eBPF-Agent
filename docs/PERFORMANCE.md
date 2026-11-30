# Performance methodology and results

QFense performance is evaluated with paired trials and committed raw data. The
primary result is the **paired delta** between baseline and agent mode for the
same workload; absolute throughput on a laptop-class VM is secondary.

Raw evidence:

- Phase 6A: [`benchmarks/phase6a/raw/`](../benchmarks/phase6a/raw/) (13 MB
  `event_latencies.csv`, `trials.csv`, `analysis.json`, `environment.json`)
- Phase 6B: [`benchmarks/phase6b/raw/`](../benchmarks/phase6b/raw/) (trials,
  ingest, SSE, recovery, correlation, Go ID check)
- Narrative: [PHASE6A.md](evidence/PHASE6A.md), [PHASE6B.md](evidence/PHASE6B.md)

Historical raw data is never deleted by the analysis scripts.

## 1. Environment

| Item | Value |
|---|---|
| Host | QFense Linux VM (single node) |
| OS | Ubuntu 22.04.5 LTS |
| Kernel | 5.15.0-204-generic |
| CPU | 12th Gen Intel Core i5-1235U, 6 logical CPUs exposed |
| Memory | 2.8 GiB (Phase 6A reports ~1.9 GiB available in WSL2) |
| Disk | 27 GB, ~14 GB available during Phase 8 |
| Agent | CO-RE loader, privileged Docker with `--pid=host` (Phase 6B) |
| Workload clock | `CLOCK_MONOTONIC`; CPU from `getrusage`; RSS from `/proc` |

Phase 6A ran on a WSL2 VM; Phase 6B ran on the current VM. Absolute numbers
differ by up to ~2× across sessions. Paired deltas are the transferable result.

## 2. Experimental design

- Ten pairs per workload (Phase 6A and 6B), randomized pair order, one warm-up
  per mode.
- Baseline = workload without the agent. Agent = same workload with the loader
  attached.
- Elapsed time is measured by the workload itself.
- Event loss = expected key-generation events minus observed workload events.
- Observation latency = log timestamp minus the agent's estimated event
  wall-clock; it is log-delivery latency, **not** eBPF program duration.
- Loader CPU is read in 10 ms scheduler ticks; short workloads have coarse CPU.
- Ring-buffer drops are reported by the loader.

Phase 6B workloads:

| Workload | Shape |
|---|---|
| `openssl_ec` | 200 EC P-256 keygens, host |
| `openssl_rsa` | 20 RSA-2048 keygens, host |
| `openssl_high` | 2,000 EC keygens, 6,000 events, host |
| `boringssl_full` / `boringssl_high` | 40 / 600 rounds, 120 / 1,800 events |
| `gnutls_full` / `gnutls_high` | 40 / 600 rounds |
| `go_mixed` / `go_high` | mixed Go crypto |
| `mixed_host` | OpenSSL + BoringSSL + GnuTLS at once |
| `container_go` | Go workload inside a container |
| `containers_multi` | OpenSSL + BoringSSL + GnuTLS in three containers |

## 3. Phase 6B workload results

Medians of ten pairs:

| Workload | Expected | Baseline s | Agent s | Paired Δ s | Overhead | Throughput ev/s | p50 ms | p95 ms | Observed | Loss | Drops |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `openssl_ec` | 600 | 0.005377 | 0.007721 | +0.002359 | +40.2% | 77,714 | 23.6 | 44.9 | 6,000 | 0 | 0 |
| `openssl_rsa` | 60 | 2.9135 | 2.8195 | −0.1373 | −4.5% | 21.3 | 0.49 | 0.81 | 600 | 0 | 0 |
| `openssl_high` | 6,000 | 0.042708 | 0.066579 | +0.023537 | +54.7% | 90,119 | 227.0 | 425.6 | 60,000 | 0 | 0 |
| `boringssl_full` | 120 | 0.7869 | 0.8064 | +0.0095 | +1.1% | 148.8 | 0.66 | 1.23 | 1,200 | 0 | 0 |
| `boringssl_high` | 1,800 | 0.017602 | 0.022365 | +0.004755 | +27.2% | 80,481 | 67.2 | 123.1 | 18,000 | 0 | 0 |
| `gnutls_full` | 120 | 0.3573 | 0.3921 | +0.0119 | +4.9% | 306.1 | 0.66 | 1.42 | 1,200 | 0 | 0 |
| `gnutls_high` | 1,800 | 0.031995 | 0.040192 | +0.008712 | +27.6% | 44,789 | 64.9 | 120.7 | 18,000 | 0 | 0 |
| `go_mixed` | 51 | 0.3996 | 0.4058 | −0.0209 | −5.0% | 125.8 | 0.53 | 56.8 | 510 | 0 | 0 |
| `go_high` | 151 | 1.1606 | 1.4882 | +0.3080 | +25.6% | 101.5 | 0.58 | 74.6 | 1,511 | 0 | 0 |
| `mixed_host` | 4,800 | 0.026447 | 0.040262 | +0.014203 | +55.8% | 119,218 | 199.6 | 360.0 | 48,000 | 0 | 0 |
| `container_go` | 101 | 2.3785 | 2.5456 | +0.1806 | +7.6% | 39.7¹ | 53.4 | 130.9 | 1,013 | 0 | 0 |
| `containers_multi` | 4,800 | 0.077920 | 0.089488 | +0.009855 | +12.8% | 53,654 | 212.6 | 405.3 | 48,000 | 0 | 0 |

¹ `container_go` throughput includes a deliberate 1.5 s attach delay in both
modes; use the paired delta, not the absolute rate.

Interpretation:

- EC key generation is the clearest per-call cost: +2.36 ms for 200 keygens and
  +23.5 ms for 2,000. The probe fires three times per keygen and the relative
  cost is large because the operation is short.
- RSA is dominated by key search; the negative median is noise, not a speed-up.
- BoringSSL/GnuTLS dense runs cost about 5–9 ms for 1,800 events; the relative
  percentage is large, the absolute cost is small.
- Three simultaneous containers add 9.9 ms for 4,800 events and preserve exact
  container attribution.
- Across 120 agent trials, 204,030 events were expected and 204,034 observed:
  zero lost key-generation events and zero ring-buffer drops.

## 4. Resources

| Workload | Events/trial | Workload CPU s | Loader CPU s | Loader RSS kB | Loader µs/event |
|---|---:|---:|---:|---:|---:|
| `openssl_ec` | 600 | 0.0077 | 0.010 | 5,152 | 16.7 |
| `openssl_high` | 6,000 | 0.0665 | 0.070 | 5,188 | 11.7 |
| `boringssl_high` | 1,800 | 0.0224 | 0.030 | 5,622 | 16.7 |
| `gnutls_high` | 1,800 | 0.0401 | 0.045 | 5,250 | 25.0 |
| `mixed_host` | 4,800 | 0.0741 | 0.040 | 5,464 | 8.3 |
| `containers_multi` | 4,800 | 0.0706 | 0.815 | 5,470 | lifecycle |
| `go_mixed` | 51 | 0.4085 | 0.100 | 21,420 | n/a |
| `container_go` | 101 | 1.0115 | 3.445 | 34,820 | lifecycle |

Loader RSS stays near 5 MB for C-library workloads; Go adds symbol tables
(~21 MB host, ~35 MB for the container scan). Container lifecycle CPU includes
discovery and attachment, not just per-event delivery.

## 5. Lifecycle

| Phase | Observed |
|---|---|
| agent start → attach | 144–151 ms for every adapter and the mixed/container sets |
| stop → exit | 136–628 ms (drain/log collection included) |
| three-container start | 188 ms (maximum across three) |
| three-container stop + removal | 1.115 s |

## 6. Bridge, database and SSE

Phase 6B bridge replay (2,000 v1.2 events per trial):

| Mode | Trials | Median replay s | Throughput ev/s | Loss | Dashboard CPU s | Dashboard RSS kB |
|---|---:|---:|---:|---:|---:|---:|
| baseline | 10 | 24.517 | 81.6 | 0 | 5.090 | 36,692 |
| agent | 10 | 24.882 | 80.4 | 0 | 5.115 | 36,648 |

The +1.48% difference is run-to-run noise; the agent is not in the HTTP/SQLite
path. High-volume replay is flat at **81–82 events/s** from 2,000 to 5,000
events, so SQLite/HTTP caps the pipeline before the agent. This is a property of
the Flask development server + SQLite implementation, not a production capacity
claim.

SSE and recovery:

- Slow client: 300/300 events delivered, p50 12.98 ms.
- Interrupted dashboard: 2,000 events spooled (~822 bytes/event), then recovered
  with zero remaining files and zero loss.

## 7. Phase 6A baseline

Phase 6A established the paired methodology and the host baseline:

| Workload | Baseline s (median) | Agent s (median) | Paired Δ | Overhead |
|---|---:|---:|---:|---:|
| `ec_p256` (200 keygens) | 0.005427 | 0.006825 | +0.001301 | +24.4% |
| `high_volume_ec` (2,000) | 0.041966 | 0.062931 | +0.020931 | +49.8% |
| `rsa2048` (20) | 2.707595 | 2.674995 | −0.088081 | noise |
| `concurrent_rsa` | 2.176573 | 2.173254 | +0.038302 | noise |
| `container_rsa` | 2.562530 | 2.736899 | +0.149801 | +5.6% |
| `openssl_sha256` | 0.106495 | 0.108961 | +0.002091 | +2.0% |
| `tls_handshake` | 0.160119 | 0.157852 | −0.002024 | noise |

Across ten agent trials 68,400 expected key-generation events plus 1,600 TLS
key-generation events were observed with zero loss. The 6,000-event burst ran
at about 95,400 events/s in Phase 6A.

## 8. Reconciliation

### Go event-count anomaly

Phase 6B observed 204,034 events against 204,030 expected: four extra
`crypto/ecdsa.GenerateKey` entry events (three `container_go` trials, one
`go_high` trial). A focused ID-preserving rerun reproduced it once (102 events,
102 distinct event IDs, 22 ECDSA entries vs 21 expected, zero drops). This is
separate emissions, not a duplicated database row or replay. It is an
**overcount, not loss**, and the cause remains open. Raw data:
`benchmarks/phase6b/raw/go_event_id_check/`.

### Correlation differences

Phase 3 controlled precision was 1.00; Phase 6B reports 0.900 on a fixture that
includes a controlled mismatch case. Correlation logic was not changed between
the phases. Real-scanner correlation remains mostly `UNRESOLVED` because the
scanner does not emit library version or runtime identity. This is a limitation
of the input contract, not a regression.

### Event IDs and latency evidence

Every event has a unique `event_id`; the three events of one keygen have three
IDs. Duplicate delivery is removed by the database unique index. The 34 MB
`event_latencies.csv` is retained as raw evidence and was not regenerated by
Phase 8. Observation latency is kubelet/Docker log delivery, not probe duration.

### Environment and disk

Phase 6A ran on WSL2 with ~1.9 GiB RAM and a 93%-full disk; Phase 6B/8 ran on
the current Ubuntu VM with 2.8 GiB RAM and ~14 GB free. Disk pressure explains
why per-trial databases and spool files were deleted after counting; only
compact CSV/JSON and the intentionally retained latency CSV remain.

### Phase 6A vs 6B

Only same-shape rows are compared:

| Workload | 6A Δ | 6B Δ | Verdict |
|---|---:|---:|---|
| 200 EC | +1.30 ms | +2.36 ms | short workload, high variance |
| 2,000 EC | +20.93 ms | +23.54 ms | within 12%; consistent |
| 20 RSA | −0.088 s | −0.137 s | noise in both |

Bridge replay (v1.1 vs v1.2 + risk assessment) and direct POST (300 vs 500
events) are not directly comparable and are not presented as improvements or
regressions.

## 9. Reproduce

```bash
cd benchmarks/phase6b
# rebuild workload binaries and run every stage (writes new raw data)
bash run_all.sh

# selected replay without overwriting the committed raw tree
python3 bench_ingest.py --replay-events 50 --replay-trials 1 \
  --high-events 50 --high-trials 1 --posts 20 --sse-events 10 \
  --sse-burst 10 --recovery-events 20 --recovery-trials 1 \
  --out /tmp/qfense-phase8-ingest
```

Phase 6B workload builds need the BoringSSL snapshot and Go toolchain described
in [benchmarks/phase6b/README.md](../benchmarks/phase6b/README.md). The
committed raw data can be re-analysed without rebuilding anything:

```bash
cd benchmarks/phase6b
python3 analyze.py
```

## 10. Threats to validity

- Single VM, laptop-class frequency scaling, 6 logical CPUs.
- Ten pairs show large effects but do not give tight confidence intervals on
  noisy RSA/Go workloads.
- Loader CPU advances in 10 ms ticks; short-workload CPU is coarse.
- Observation latency is log delivery, not probe duration.
- Ring-buffer drops are silent when they occur; workload loss is checked
  against exact expected counts.
- The SSE burst did not exceed the consumer drain rate, so bounded-queue drops
  were not exercised.
- Absolute throughput is not a production capacity claim.
