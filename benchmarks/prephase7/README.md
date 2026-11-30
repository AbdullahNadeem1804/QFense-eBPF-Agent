# Pre-Phase 7 reproductions

This directory contains the two bounded reproductions used by
`docs/evidence/PREPHASE7-READINESS.md`.

- `openssl_threads.c` — three threads create their own `EVP_PKEY_CTX` and
  concurrently generate RSA-1024, EC P-256 and ED25519 keys.
- `openssl_seq.c` — the same three algorithms sequentially, as a control.
- `run_repros.py` — builds the C workloads, runs them under the real loader,
  runs the Phase 6B `container_go` workload, and writes `raw/repro.json`.

## Prerequisites

A rootless-capable Docker daemon, the built loader (`make -C core-agent
loader`), the host `libcrypto.so.3`, and the same host libraries used by the
Phase 6B benchmarks. Run from the repository root:

```bash
make -C core-agent loader
python3 benchmarks/prephase7/run_repros.py --go-trials 10
```

The OpenSSL run deliberately uses the host library and `--host-mount`. The Go
run uses the exact `container_go` workload from `benchmarks/phase6b`.

## Expected result after the fixes

- OpenSSL: three threads, each with exactly one algorithm; 60 started and 60
  successful keygens per algorithm at the default 60 iterations; zero threads
  with mixed algorithms; the sequential control reports RSA/EC/ED25519.
- Go: every trial reports 101 events (21 ECDSA, 20 each RSA/Ed25519/ECDH
  P-256/X25519) and zero anomalies.

The raw loader logs are not retained by this harness; only the attribution
counts and per-thread matrix. `benchmarks/phase6b/raw/event_id_dataset` holds a
separate traceable run.
