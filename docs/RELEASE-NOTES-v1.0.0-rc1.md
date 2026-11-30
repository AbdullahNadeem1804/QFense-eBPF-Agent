# QFense eBPF Agent `v1.0.0-rc1` release notes

Release date: 30 November 2026
Branch: `phase8-release`
Tag: `v1.0.0-rc1` (created locally only after the Phase 8 acceptance tests pass)
Base: Phase 7 `5f215c4` (`phase7-security-hardening`)

## What this is

`v1.0.0-rc1` is the first release candidate of the QFense runtime cryptographic
observability research prototype. It observes supported key-generation
operations with eBPF uprobes, preserves event-time process/library/container
identity, produces an evidence-aware risk assessment and exports a CycloneDX
1.7 CBOM. It is a **single-node research release**, not a production-hardened
multi-tenant product.

## Highlights

- **Four adapters:** OpenSSL 3, BoringSSL, GnuTLS and Go `crypto`.
- **Event-time attribution:** container identity is resolved from the event-time
  cgroup; an unresolved cgroup is reported as `UNRESOLVED`, never guessed.
- **Strict contracts:** versioned event schemas v1.0/v1.1/v1.2 with
  `additionalProperties: false`; the bridge and control plane both validate.
- **Explainable risk:** versioned ruleset, named confidence factors, explicit
  unknowns, per-assessment ruleset hash.
- **Standard output:** schema-validated CycloneDX 1.7 CBOM and a static/runtime
  correlation report.
- **Bounded security posture:** no `privileged`, no `hostNetwork`, read-only
  root, no service-account token, six capabilities, authenticated dashboard and
  ingest, CSRF, rate limiting and private secrets.

## Validated in this release

| Item | Result |
|---|---|
| Clean-checkout build and tests | all Phase 0–7 suites pass |
| Release image | built from the release commit and identified by digest |
| Kubernetes | separate candidate DaemonSet reached `1/1 Ready` |
| Adapters | four adapters attached and observed |
| Host / container-local / multi-container | observed and attributed |
| Control plane | ingest, SQLite, dashboard, SSE and CBOM validated |
| Rollback | candidate removed, stable DaemonSet unchanged |
| Event accounting | 204,030 expected / 204,034 observed, zero measured loss, zero ring-buffer drops |
| Dependencies | `pip-audit` clean for bounded requirements |

The exact transcripts and digests are in `docs/evidence/PHASE8.md` and
`docs/evidence/phase8/`.

## Compatibility

- x86_64 Linux 5.15+ with BTF, validated on Ubuntu 22.04.5 and K3s
  v1.37.2+k3s1.
- clang 14, libbpf 0.5.0, bpftool 5.15.224 for the build.
- Python 3.10+ with the bounded requirements in `requirements.txt`.
- Other distributions and ARM64 are unvalidated.

## Known issues

1. **Go overcount:** four extra `crypto/ecdsa.GenerateKey` entry events were
   observed across 204,034 events. The IDs are distinct, so this is separate
   emission, not duplicate storage. The cause is not root-caused. It is an
   overcount, not loss.
2. **Host pod identity:** `namespace` and `pod_name` remain `UNRESOLVED` for
   host events.
3. **Coverage:** key generation only; signing, verification, encryption, KDF and
   TLS cipher-suite negotiation are not instrumented. Key size, curve, scheme
   and usage are not observed.
4. **Unsupported:** OpenSSL 1.1.1, NSS, statically linked C crypto and stripped
   Go binaries.
5. **Throughput:** the bridge/Flask/SQLite path is bounded at about 81–82
   events/s in the validated implementation.
6. **Privilege:** the agent runs as root inside the container and needs
   `CAP_SYS_ADMIN` on the validated kernel; seccomp and AppArmor are
   unconfined.
7. **Hardening gaps:** no mTLS, image signing, SLSA provenance, OS-layer CVE
   scan, HA or multi-node aggregation. Flask's development server is used; put
   it behind TLS and a production WSGI server for any shared deployment.

## Upgrade and rollback

The stable `qfense-agent` is not replaced by this release candidate. Apply
`deploy/phase8/daemonset-candidate.yaml` beside it, run the acceptance checks,
and remove the candidate to roll back. Promotion to the stable name is a
separate, explicit step documented in `docs/DEPLOYMENT.md`.

## Verification

```bash
sha256sum -c SHA256SUMS
git verify-tag v1.0.0-rc1     # if the tag is signed
make -C core-agent
bash tests/phase7/run_tests.sh
```

Source archives and the release manifest are generated outside the repository
under `~/qfense-release/`; see `docs/BUILD.md`.
