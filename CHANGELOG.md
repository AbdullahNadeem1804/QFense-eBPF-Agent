# Changelog

All notable changes to the QFense eBPF Agent are recorded here. The project
uses a phase-based development history; each phase has an evidence document in
`docs/evidence/`.

## [1.0.0-rc1] — 2026-11-30

First release candidate of the validated single-node research release.

### Added

- Final documentation set: architecture, installation, build, deployment,
  configuration, API, event schema, CBOM, risk engine, correlation,
  performance, compatibility, security, limitations, troubleshooting,
  reproducibility, demo plan and parent-repo integration proposal.
- Technical paper `docs/paper/QFENSE-TECHNICAL-PAPER.md` with a targeted
  related-work comparison and explicit limitations.
- Phase 8 evidence index and clean-install / Kubernetes validation transcripts.
- Final candidate DaemonSet manifests (`deploy/phase8/`).
- Release manifest, source archive and checksum procedure.

### Verified in this release

- All Phase 0–7 regression suites pass from a clean checkout.
- The exact release image is built from the release commit, imported into the
  node's containerd store and deployed as a separate candidate DaemonSet.
- The candidate starts, attaches all four adapters, observes host and
  container-local key generation, attributes three concurrent containers,
  delivers to the control plane, serves the dashboard, exports a schema-valid
  CycloneDX 1.7 CBOM, and rolls back cleanly.
- 204,030 expected key-generation events and 204,034 observed across the
  Phase 6B campaign, with zero measured loss and zero ring-buffer drops.
- `pip-audit` reports no known vulnerabilities for the bounded Python
  requirements.

### Known issues

- Four extra Go `crypto/ecdsa.GenerateKey` entry events remain unexplained.
  This is an overcount, not loss.
- `namespace` and `pod_name` remain `UNRESOLVED` for host events.
- OpenSSL 1.1.1, NSS, static C crypto and stripped Go binaries are unsupported.
- The bridge/control-plane path is bounded at roughly 81–82 events/s in the
  validated Flask/SQLite implementation.
- The agent requires root inside the container and `CAP_SYS_ADMIN` on the
  validated kernel; seccomp and AppArmor are unconfined.
- No OS-layer image CVE scan, image signing, mTLS, HA or multi-node support.

## [0.7.0] — Phase 7

### Added

- Security hardening: removed `privileged`, `hostNetwork`, writable root and
  the default service-account token.
- Least-privilege candidate DaemonSet with six capabilities.
- Ingest bearer authentication, dashboard session authentication, CSRF,
  login rate limiting, security headers and bounded input.
- Private secret files, database/backup permissions and migration backups.
- Candidate image and DaemonSet validation plus rollback.

## [0.6.0] — Phase 6A / 6B

### Added

- Paired-trial benchmark harness with raw CSV/JSON retention.
- Expanded workload matrix: OpenSSL, BoringSSL, GnuTLS, Go, mixed host and
  multi-container.
- Ingest, SSE, recovery, correlation and event-ID checks.
- Performance methodology and evidence documents.

## [0.5.0] — Phase 5

### Added

- Versioned, evidence-aware risk engine.
- Explainable assessments with confidence factors, unknowns and
  recommendations.
- Assessment schema and API endpoint.

## [0.4.0] — Phase 4

### Added

- BoringSSL, GnuTLS and Go adapters.
- Adapter/probe provenance in schema v1.2.
- Multi-library and container-local validation.

## [0.3.0] — Phase 3

### Added

- Static/runtime correlation with `MATCHED`, `STATIC_ONLY`, `RUNTIME_ONLY`,
  `VERSION_MISMATCH`, `ALGORITHM_MISMATCH` and `UNRESOLVED`.
- Controlled fixture with ground truth and a real-scanner baseline.

## [0.2.0] — Phase 2

### Added

- Process, library and workload identity in schema v1.1.
- Event-time cgroup persistence and container attribution.

## [0.1.0] — Phase 1

### Added

- Versioned event schemas, strict validation and idempotent `event_id`
  persistence.
- Durable bridge spool, retries and log checkpoints.
- CycloneDX 1.7 export with schema validation.
- SSE dashboard and bounded client queues.

## [0.0.0] — Phase 0

### Added

- Initial CO-RE agent, OpenSSL uprobe, JSON output and bridge.
- Provenance fields and event-time cgroup capture.
