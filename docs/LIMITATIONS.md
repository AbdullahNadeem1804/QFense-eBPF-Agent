# Known limitations

This list is part of the result. A limitation is recorded with the evidence
that established it; it is not hidden behind a success claim.

## 1. Platform and architecture

| Limitation | Status | Evidence |
|---|---|---|
| x86_64 only | unsupported elsewhere | BPF programs use `PT_REGS_PARM*` for x86_64 |
| Linux 5.15+ with BTF | required | build/runtime dependency; no BTF means no CO-RE build |
| single-node control plane | unsupported multi-node | SQLite + one dashboard |
| K3s validated only | other Kubernetes distributions untested | Phase 7/8 validation |
| no Windows/macOS agent | unsupported | eBPF/uprobe design |

## 2. Instrumentation coverage

| Limitation | Status | Consequence |
|---|---|---|
| statically linked OpenSSL/BoringSSL/GnuTLS | unsupported | no mapped shared object to discover |
| NSS | no adapter | no events, no placeholder |
| OpenSSL 1.1.1 | explicitly rejected | no provider API; not attached |
| stripped Go binary | explicitly unsupported | no symbol table; no events |
| Go lifecycle | entry only | `Keygen Started` only; no success/failure |
| OpenSSL concurrent contexts | partial | algorithm state is process-keyed; concurrent different algorithms in one process can cross-contaminate the name |
| hidden/removed symbols | unsupported | object is reported unsupported |
| inline/macro helpers | unsupported | no callable symbol (for example BoringSSL `CBS_init`) |
| BoringSSL versions | one pinned snapshot validated | other revisions must be re-tested; symbol identity rejects rather than guesses |
| NID mappings beyond exercised rows | mapped, not all live-tested | only RSA/EC/X25519/Ed25519 were exercised for BoringSSL; RSA/ECDSA/X25519/Ed25519 for GnuTLS |
| TLS cipher-suite negotiation | not instrumented | cannot report negotiated suites or certificate keys |
| signing/verification/encryption/KDF | not instrumented | CBOM is key-generation only |
| key size, curve, scheme, usage, lifetime | not observed | risk is algorithm-level; CBOM does not infer |
| silent ring-buffer drops | residual | zero drops in short bursts; sustained overload not guaranteed |

## 3. Attribution

- Container identity is resolved from the event-time `cgroup_id`. It survives a
  short-lived process, but an already-deleted cgroup yields `UNRESOLVED` rather
  than a guessed ID.
- `namespace` and `pod_name` remain `UNRESOLVED` for host events. This is a
  pre-existing Phase 2 limitation.
- Legacy events without `cgroup_id` fall back to `/proc/<pid>/cgroup`, which can
  be wrong after PID reuse; the bridge does not use that fallback when an
  event-time cgroup was recorded.
- `library_path` is a representative path for an inode shared by host and
  container; use `library_dev`/`library_ino` for identity.
- Three simultaneous containers were attributed exactly in Phase 6B/8; this is
  not a proof for every cgroup layout.

## 4. Risk intelligence

- Severity is algorithm-level, not an exploit prediction or a probability.
- A post-quantum family observation is INFO, not a safety or compliance claim.
- `QF-R5-010` (CRITICAL) cannot fire from unmodified agent events because the
  agent does not observe key parameters; the HTTP endpoint refuses to set
  `verified = true` from a network claim.
- Confidence is ordinal and evidence-based; it is not a probability of
  compromise.
- Rules are versioned code, not learned. A rule change requires a new ruleset
  version and hash.

## 5. Correlation

- The real companion scanner emits no library version or runtime identity, so
  real correlation is mostly `UNRESOLVED` (9/9 in the baseline).
- `STATIC_ONLY` is scoped to the supplied window and does not mean "unused".
- `RUNTIME_ONLY` means "not in the supplied inventory".
- Algorithm-name overlap alone is not a match.
- The tool does not execute the scanner and does not validate its findings.

## 6. Performance and capacity

- Single VM, six logical CPUs, laptop-class frequency scaling; absolute numbers
  vary by session and are not a production capacity claim.
- Ten paired trials show large effects but not tight confidence intervals on
  noisy RSA/Go workloads.
- Loader CPU is read in 10 ms ticks; short-workload CPU is coarse.
- Observation latency is log delivery, not probe duration.
- The bridge/dashboard path caps at about 81–82 events/s on this implementation;
  SQLite and the Flask development server are the bottleneck.
- The SSE burst did not exceed the consumer drain rate, so bounded-queue drops
  were not exercised.
- A rare extra Go ECDSA entry event (4 of 204,034) is not root-caused; it is an
  overcount, not loss.
- Disk was 93% full in Phase 6A; per-trial databases/spools were deleted after
  counting, but the 34 MB latency CSV and the raw evidence were retained.

## 7. Security and operations

- The agent needs root inside the container and `CAP_SYS_ADMIN` for host
  uprobes on this kernel; seccomp/AppArmor are unconfined.
- Static bearer token; no mTLS, rotation API or workload identity.
- Flask development server; no built-in TLS; dashboard not containerized.
- No OS-layer image CVE scan, image signing or SLSA provenance.
- No HA, replication or multi-node aggregation.
- No production WSGI server or reverse-proxy configuration is shipped.
- The dashboard has no user accounts or RBAC beyond "authenticated operator";
  audit logging is application logging, not a tamper-evident audit trail.

## 8. Research claims

- The literature comparison in the paper is a targeted review, not a
  systematic review. Novelty claims are limited to the combination evaluated
  here and are explicitly framed as "we did not find in the reviewed sources".
- The benchmark does not cover TLS session establishment, long-running
  processes, multi-node clusters or adversarial workloads.
- No independent reproduction has been performed; the release provides the
  commands and raw data for one.

## 9. What would change these conclusions

- a different kernel/libbpf/compiler version;
- a BoringSSL snapshot with different symbols;
- a different cgroup driver or container runtime;
- a production WSGI server and TLS terminator;
- a static scanner that emits version and runtime identity;
- sustained load beyond the short bursts measured here.
