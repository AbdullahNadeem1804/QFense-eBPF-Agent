# Evidence index

Every phase has an evidence document recording what was run, in which
environment, with which result. Raw data and transcripts are kept next to the
document where practical. Phase 8 is the release audit and cross-phase
reconciliation.

| Phase | Scope | Evidence |
|---|---|---|
| 0 | CO-RE agent, OpenSSL uprobe, provenance, event-time cgroup capture | [PHASE0.md](PHASE0.md) |
| 1 | Versioned schema, idempotent ingest, spool/retry, CBOM, SSE | [PHASE1.md](PHASE1.md), [PHASE1-FOLLOWUP.md](PHASE1-FOLLOWUP.md), [PHASE1-RECOVERY.md](PHASE1-RECOVERY.md) |
| 2 | Process, library and workload identity; event-time attribution | [PHASE2.md](PHASE2.md) |
| 3 | Static/runtime correlation and controlled evaluation | [PHASE3.md](PHASE3.md), [phase3-metrics.json](phase3-metrics.json) |
| 4 | BoringSSL, GnuTLS and Go adapters; schema v1.2 | [PHASE4.md](PHASE4.md) |
| 5 | Evidence-aware risk engine and assessment schema | [PHASE5.md](PHASE5.md) |
| 6A | Baseline paired-trial performance campaign | [PHASE6A.md](PHASE6A.md) |
| 6B | Expanded workloads, ingest/SSE/recovery, anomalies | [PHASE6B.md](PHASE6B.md) |
| 7 | Security hardening, least privilege, deployment | [PHASE7.md](PHASE7.md) |
| 8 | Release audit, clean install, final Kubernetes validation, paper | [PHASE8.md](PHASE8.md) |

Additional directories:

- `phase1/`, `phase1-followup/`, `prephase7/` — captured logs, fixtures and
  manifests for those phases.
- `phase8/` — Phase 8 transcripts, image digest, test summary, CBOM and
  screenshot checklist. The directory is created during the release run; if an
  item could not be captured, the index in `PHASE8.md` says so instead of
  substituting a simulated result.
- `../benchmarks/phase6a/raw/` and `../benchmarks/phase6b/raw/` — historical
  benchmark data, including the large latency CSV. These are evidence and are
  never deleted or rewritten by release scripts.

## Reading order

1. `PHASE8.md` — what the release claims and what it does not.
2. `../RELEASE-NOTES-v1.0.0-rc1.md` — user-facing changes and known issues.
3. `../LIMITATIONS.md` and `../SECURITY.md` — scope and residual risk.
4. `PHASE6A.md` / `PHASE6B.md` — performance evidence and the Go overcount.
5. The phase document for any specific capability.

## Status vocabulary

| Term | Meaning |
|---|---|
| IMPLEMENTED | code exists and is wired into the product path |
| TESTED | an automated test exercises it |
| VALIDATED | exercised end-to-end on the documented environment with captured evidence |
| PARTIALLY IMPLEMENTED | works for a documented subset |
| UNSUPPORTED | deliberately not supported; the system reports it rather than guessing |
| PLANNED | not implemented in this release |
