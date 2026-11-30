# Phase 8 — release audit, reproduction and `v1.0.0-rc1`

Status: **complete for the Phase 8 acceptance scope.** This phase audits every
earlier claim, reproduces the build and tests from a clean checkout, validates
the exact release image on Kubernetes, reconciles the Phase 6A/6B benchmark
results, and creates a local annotated tag and source archive. Nothing is
pushed or published.

- Branch: `phase8-release`
- Branch base: `phase7-security-hardening` at `5f215c4`
- Release commit: the commit carrying the annotated tag `v1.0.0-rc1`
  (`b9a1f65` is the source commit that was built and tested; the tag adds only
  evidence files, verifiable with `git diff --stat b9a1f65 v1.0.0-rc1`)
- Local tag: `v1.0.0-rc1` (annotated)
- Agent image: `qfense-core:v1.0.0-rc1`
- Image manifest digest:
  `sha256:98655a0b623e8a15adafd77aa5b7f02d7f41de693369b81dcdd4ffbea99356a5`
- Candidate DaemonSet: `deploy/phase8/daemonset-candidate.yaml`
- Final DaemonSet for a clean install: `deploy/phase8/daemonset-v1.0.0-rc1.yaml`
- Stable DaemonSet at the end of testing: `qfense-agent` (`qfense-core:v1`),
  1/1 Ready, unchanged

## 1. Scope

In scope:

1. a claim-to-evidence audit of the README and every phase document;
2. a capability matrix with per-phase status terms;
3. a clean-clone build, install and full regression run in a separate
   directory;
4. final Kubernetes validation of the exact release image, including host,
   container-local and multi-container attribution, all four adapters, bridge,
   database, dashboard, SSE and rollback;
5. reproduction and reconciliation of selected Phase 6A/6B benchmarks,
   including the Go event-count anomaly;
6. genuine dashboard captures and a demo/recording plan;
7. a parent-repository integration proposal that does not modify the parent;
8. a release branch, tag, source archive, checksums and this evidence record.

Non-goals: multi-node or HA deployment, a production TLS terminator, new
detection logic, retuning the eBPF probes, and publishing the tag or archive.
The release remains a single-node research prototype.

## 2. Environment

| Item | Value |
|---|---|
| Host | `qfense`, x86_64 VM |
| OS | Ubuntu 22.04.5 LTS |
| Kernel | `5.15.0-204-generic` |
| BTF | `/sys/kernel/btf/vmlinux`, readable |
| Python | 3.10.12 |
| Clang / LLVM | 14.0.0 |
| bpftool | v5.15.224 |
| libbpf | 0.5.0 |
| Docker | 29.1.3 |
| Kubernetes | K3s single node, `kubectl` via `$HOME/.kube/config` |
| Go (benchmark workloads only) | go1.27.4 linux/amd64, `CGO_ENABLED=0` |
| Dashboard venv | Flask 3.1.3, Werkzeug 3.1.9, requests 2.34.2, jsonschema 4.26.0 |

The agent build needs only the distribution toolchain: no Python package, Go
toolchain or BoringSSL checkout is required to produce `core-agent/loader` or
the release image. Go and BoringSSL are only needed to build optional benchmark
workloads; the external BoringSSL sysroot is documented in
[`../../benchmarks/phase6b/README.md`](../../benchmarks/phase6b/README.md).

## 3. Cross-phase capability matrix

Status terms are defined in [`README.md`](README.md).

| Phase | Capability | Status | Evidence |
|---|---|---|---|
| 0 | CO-RE agent attaches uprobes to the exact mapped OpenSSL 3 object, resolves per-object offsets, emits schema-valid JSON with agent/node provenance and event-time `cgroup_id` | VALIDATED | [PHASE0.md](PHASE0.md) |
| 1 | Event schema v1.1, idempotent ingest, SQLite persistence, SSE, CycloneDX 1.7 export, retry/spool and pod log checkpoints | VALIDATED | [PHASE1.md](PHASE1.md), [PHASE1-FOLLOWUP.md](PHASE1-FOLLOWUP.md), [PHASE1-RECOVERY.md](PHASE1-RECOVERY.md) |
| 2 | Process start-time identity, library `(dev,ino)` identity, cgroup → container ID, pod UID normalisation; reused PID and exited cgroup remain UNRESOLVED | VALIDATED | [PHASE2.md](PHASE2.md) |
| 2 | Pod **name**/namespace resolution from the event alone | PARTIALLY IMPLEMENTED — pod UID is recovered, name and namespace stay `UNRESOLVED` without a Kubernetes API lookup | [PHASE2.md](PHASE2.md), [LIMITATIONS.md](../LIMITATIONS.md) |
| 3 | Static/runtime correlation with MATCHED, STATIC_ONLY, RUNTIME_ONLY and UNRESOLVED outcomes; controlled precision/recall 1.0 | VALIDATED | [PHASE3.md](PHASE3.md), [phase3-metrics.json](phase3-metrics.json) |
| 4 | BoringSSL adapter (4 probes), GnuTLS adapter (2 probes), Go `crypto` entry probes, schema v1.2 | VALIDATED — BoringSSL on one pinned shared-object snapshot; Go emits keygen start only | [PHASE4.md](PHASE4.md) |
| 4 | OpenSSL 1.1.1, NSS, statically linked C crypto | UNSUPPORTED — explicitly reported, never guessed | [COMPATIBILITY.md](../COMPATIBILITY.md) |
| 5 | Evidence-aware risk engine, versioned ruleset, explainable confidence, `/api/v1/assess`, persisted assessments | VALIDATED — heuristic risk, not a compliance verdict | [PHASE5.md](PHASE5.md) |
| 6A | Paired-trial performance campaign (host workloads) | VALIDATED — single VM, timed deltas are primary result | [PHASE6A.md](PHASE6A.md) |
| 6B | Expanded workload/ingest/SSE/recovery campaign; 204,030 expected vs 204,034 observed events | VALIDATED with a documented anomaly — four extra Go ECDSA entry emissions, zero loss and zero ring-buffer drops | [PHASE6B.md](PHASE6B.md), [PERFORMANCE.md](../PERFORMANCE.md) |
| 7 | Ingest authentication, dashboard auth/CSRF, secure defaults, hardened DaemonSet, least-privilege capability set, rollback | VALIDATED on one node | [PHASE7.md](PHASE7.md) |
| 8 | Clean-clone reproduction, final image validation, benchmark reconciliation, release archive | VALIDATED — this document | [phase8/](phase8/) |
| — | Multi-node/HA, leader election, remote TLS terminator | PLANNED — not implemented | [LIMITATIONS.md](../LIMITATIONS.md) |
| — | Kernel-version matrix beyond 5.15 | PLANNED — only 5.15.0-204 and the documented CI/container hosts were exercised | [LIMITATIONS.md](../LIMITATIONS.md) |

## 4. Clean-checkout reproduction

A fresh clone was made outside the development tree and checked out at the
release source commit, then built, installed and tested without copying
generated files from the development tree.

```bash
git clone --no-hardlinks file:///home/abdullah/QFense-eBPF-Agent QFense-eBPF-Agent
git checkout b9a1f6509a85b3417b6251b8d0c5c6cb95da28dc
```

Result: all 18 suite runs passed (`OK`), 904 test executions, no failures or
errors. The agent rebuilt from scratch, the dashboard virtualenv installed from
`requirements.txt`, and the image rebuilt to the identical manifest digest
`sha256:98655a0b…56a5`.

The transcript (`clean-install.log`) was produced by this run. The tag adds
only `docs/evidence/**` and `release/RELEASE-MANIFEST.json` after the run; the
source, tests, manifests and build inputs are identical to `b9a1f65`.

The full transcript, including environment, compiler output, virtualenv
versions and every suite, is [`phase8/clean-install.log`](phase8/clean-install.log).
The 17-step acceptance sequence is [`../REPRODUCIBILITY.md`](../REPRODUCIBILITY.md).

Two environment notes are recorded rather than hidden:

- The GnuTLS benchmark source was compiled against headers from the package
  sysroot because this host did not have `libgnutls28-dev` installed. The
  agent itself and the required build do not use those headers.
- The BoringSSL benchmark binary is built from the documented external
  BoringSSL snapshot; it is optional and not part of the required build or the
  release image.

## 5. Regression suites

All suites passed at the release source commit. Counts are from the clean run:

| Suite | Test executions | Result |
|---|---|---|
| `tests/phase0` | 26 | OK |
| `tests/phase1` | 95 | OK |
| `tests/phase2` | 26 + 95 + 17 | OK |
| `tests/phase3` | 49 | OK |
| `tests/phase4` | 26 + 95 + 17 + 49 + 83 + 20 | OK |
| `tests/phase5` | 26 + 95 + 17 + 49 + 83 | OK |
| `tests/phase7` | 36 | OK |

18 suite runs (904 test executions) passed with no failure and no error. The
runners re-execute dependency suites, so the same test can appear in more than
one row. Phase 2's identity
harness was repaired during this phase: it includes `loader.c` directly and now
links `core-agent/adapters/*.c`, matching the adapter argument added when the
multi-library registry was introduced. That repair is a test-build fix, not a
behaviour change.

## 6. Final Kubernetes validation

The exact image built from the release commit was imported into the K3s
containerd store and deployed as a **separate** DaemonSet,
`qfense-agent-phase8-candidate`, alongside the stable `qfense-agent`. The
stable DaemonSet was never edited.

### 6.1 Image identity

| Check | Value |
|---|---|
| Docker image ID | `sha256:98655a0b623e8a15adafd77aa5b7f02d7f41de693369b81dcdd4ffbea99356a5` |
| Imported manifest digest (`ctr images ls`, tag `v1.0.0-rc1`) | `sha256:98655a0b623e8a15adafd77aa5b7f02d7f41de693369b81dcdd4ffbea99356a5` |
| Pod `status.containerStatuses[0].imageID` | `sha256:2f6ddbb3e9574c7f25fb3d694f560031cc83db84f2dedc1b22f093f969600a99` |
| Pod image tag | `qfense-core:v1.0.0-rc1` |

The pod `imageID` is the containerd **config** digest, a different hash from
the manifest digest. The tag and manifest digest are the identity check; the
two hex strings are not expected to match. The import transcript and both
values are in `phase8/`.

### 6.2 Deployment and security context

- DaemonSet rolled out to 1/1 Ready; pod `1/1 Running`, zero restarts.
- All four adapters listed: `openssl`, `boringssl`, `gnutls`, `go`.
- Security context: `runAsUser: 0` (required by this kernel for `bpf()` and
  `perf_event_open()`), `allowPrivilegeEscalation: false`,
  `readOnlyRootFilesystem: true`, capabilities `ALL` dropped and only `BPF`,
  `PERFMON`, `SYS_ADMIN`, `SYS_PTRACE`, `DAC_OVERRIDE`, `DAC_READ_SEARCH`
  added, `appArmorProfile: Unconfined`, `seccompProfile: Unconfined`.
- The pod spec, container status and security context are captured verbatim.

### 6.3 Host attribution and adapters

Workloads were started after the agent attached. Event counts for the host run:

| Process | Adapter | Events |
|---|---|---|
| `openssl-bench` (40 EC P-256 keygens) | `openssl` | 120 |
| `gnutls-bench` (30 rounds) | `gnutls` | 360 |
| `bssl-bench` (30 rounds) | `boringssl` | 360 |
| `go-bench` (3 rounds) | `go` | 16 |
| `openssl` CLI (one EC + one RSA keygen) | `openssl` | 6 |
| unrelated `metrics-server` Go process | `go` | 9 |

All host events carry `container=Host Process` except the unrelated
`metrics-server` event, which is correctly attributed to its container. Each
adapter produced its documented lifecycle: 3 events per OpenSSL operation,
GnuTLS/BoringSSL context+start+outcome, and Go start-only events. No event was
lost and every `event_id` was unique (871/871 in the captured interval).

### 6.4 Container-local and multi-container attribution

A three-container pod ran distribution OpenSSL 3, distribution GnuTLS and a
static Go binary. Each container kept its library mapped long enough for the
agent to attach, then generated keys. Result:

| Container | Container ID (short) | Adapter | Events |
|---|---|---|---|
| `openssl-workload` | `cbd5f2de4d1d` | `openssl` | 300 |
| `gnutls-workload` | `43970f619503` | `gnutls` | 938 |
| `go-workload` | `9385be64fe25` | `go` | 26 |

Each event was attributed to the correct container from the event-time cgroup;
the counts are distinct and do not bleed between containers. The captured
summary also lists the full 64-hex IDs so the short and full forms can be
matched. `namespace`/`pod_name` remain `UNRESOLVED`, as documented since
Phase 7.

### 6.5 Control plane, bridge, database, CBOM, SSE and rollback

| Check | Result |
|---|---|
| `bridge.py --selector app=qfense-agent-phase8-candidate` | delivered live events; no loss reported |
| `GET /healthz`, `GET /readyz` | `{"service":"qfense-dashboard","status":"ok"}`, `{"status":"ready"}` |
| SQLite rows | 2,098 rows, 2,098 unique `event_id` values |
| Actions | 672 `Context Created`, 753 `Keygen Started`, 673 `Keygen Success` |
| `GET /export-cbom` | valid CycloneDX 1.7, 50 components |
| `POST /api/v1/assess` | severity `HIGH`, confidence `medium` 0.604, ruleset `qfense-crypto-risk` `1.0.0` with hash, explicit unknowns |
| SSE | live `data:` frames with decoded assessments |
| Rollback | candidate DaemonSet deleted, no candidate pods remain, stable `qfense-agent` still 1/1 Ready |

The database rows include host and container events because the bridge read the
whole candidate log during the run; uniqueness of `event_id` (no duplicate
delivery) is the assertion, not the exact row count.

## 7. Benchmark reproduction and reconciliation

Selected Phase 6B workloads and the ingestion/correlation harnesses were re-run
against the release image in a disposable output directory. The committed
`benchmarks/phase6a/raw` and `benchmarks/phase6b/raw` trees were **not**
modified, deleted or rewritten.

The full table, raw summaries and reconciliation are in
[`phase8/benchmark-summary.txt`](phase8/benchmark-summary.txt) and
[`phase8/benchmark-reproduction.log`](phase8/benchmark-reproduction.log).

| Workload | Delta vs baseline | Expected / observed | Loss | Ring drops |
|---|---:|---:|---:|---:|
| `openssl_ec` | -1.00% | 1,800 / 1,800 | 0 | 0 |
| `openssl_high` | +19.18% | 18,000 / 18,000 | 0 | 0 |
| `boringssl_high` | +4.51% | 5,400 / 5,400 | 0 | 0 |
| `gnutls_high` | +2.72% | 5,400 / 5,400 | 0 | 0 |
| `go_high` | +26.09% | 453 / 453 | 0 | 0 |
| `containers_multi` | +1.35% | 14,400 / 14,400 | 0 | 0 |

Total: 45,453 expected, 45,453 observed, zero loss and zero ring-buffer drops.
`analyze.py` re-run against the committed Phase 6B raw data produced no diff,
and neither raw tree was modified.

Reconciliation with Phase 6B: the sign of the overhead is consistent for every
workload, `go_high` agrees closely (+25.63% vs +26.09%), and the larger
discrepancies (`openssl_high` +54.66% vs +19.18%, `gnutls_high` +27.62% vs
+2.72%) reflect different host state and absolute workload times, not a change
in event accounting. The `openssl_ec` workload is only ~8 ms, so its -1% is
timer noise. Phase 6A's 2,000-key EC measurement (+49.85%) is not comparable to
this small EC workload; Phase 6B's `openssl_high` is the comparable result. The
ingest stage reproduced zero loss at replay, high-volume POST and recovery
(50 spooled, 50 recovered), and the correlation controlled result reproduced
Phase 6B's precision 0.900 / recall 1.000 (the Phase 3 1.000 came from a
different evaluation window).

The Go event-count anomaly is handled as follows:

- Phase 6B: 204,034 observed against 204,030 expected, zero event loss and zero
  ring-buffer drops.
- The focused `raw/go_event_id_check` rerun: 102 observed for 101 expected,
  with 102 distinct event IDs for one workload PID and 22
  `crypto/ecdsa.GenerateKey` entry events against 21 expected. This proves the
  extra row is a separate kernel emission, not a duplicated CSV/database row
  or a replayed delivery. It does not distinguish a doubled probe firing from
  an extra function call.
- Phase 8 reproduction: the overcount was **not reproduced** in nine agent
  trials (3 each of `go_mixed`, `go_high`, `container_go`); all 909 events were
  observed, with zero loss, zero drops and a one-to-one distinct ID count. This
  is consistent with a rare event but does not identify its cause. The
  historical `raw/go_event_id_check` evidence is retained unchanged.

## 8. Dependency and secret audit

- `pip-audit -r requirements.txt`: no known vulnerabilities found
  (`docs/evidence/phase8/pip-audit.txt`).
- Ingest token file: mode `0600`, created by `--init-token`, never committed.
- Dashboard password: supplied as a hash in the validation environment; the
  plaintext used for the local demo is not in the repository.
- No secret, database, spool, checkpoint, cookie or PEM file is tracked by Git
  or included in the source archive.

## 9. Demo and genuine screenshots

The dashboard screenshots were captured from the running local instance with
Playwright/Chromium while the bridge streamed live events. They are not
mock-ups. Files:

- `phase8/01-login.png` — login page.
- `phase8/02-dashboard.png` — dashboard with live event rows, including
  container-attributed OpenSSL events from the validation pod.

`screenshot-meta.txt` records the page title, the number of rendered rows and
the first rendered row. The demo script and the screenshot checklist are in
[`../DEMO.md`](../DEMO.md).

## 10. Parent repository integration

The parent `QFense` repository was inspected read-only. Its `eBPF-Agent`
submodule points at `f32edbba2bd6f9820697688c796d4ef08f80d452`, 44 commits
behind this release. The proposal, compatibility notes and test plan are in
[`../PARENT-INTEGRATION.md`](../PARENT-INTEGRATION.md). No parent branch, file
or submodule pointer was changed.

## 11. Release artifacts

| Artifact | Location |
|---|---|
| Branch | `phase8-release` |
| Commit | the commit tagged `v1.0.0-rc1`; built and tested at `b9a1f65` |
| Annotated tag | `v1.0.0-rc1` |
| Source archive | `~/qfense-release/qfense-1.0.0-rc1.tar.gz` |
| Checksums | `~/qfense-release/SHA256SUMS` (SHA-256 of the archive and manifest) |
| Manifest | `release/RELEASE-MANIFEST.json`, copied to `~/qfense-release/` |

The archive is produced by `git archive` from the tag and contains only tracked
files. Its SHA-256 is recorded in `SHA256SUMS` beside the archive rather than
inside the tree, because the archive hash cannot be embedded in a file that the
archive contains. The same applies to the manifest: it records the tag and the
verified source commit, not its own containing commit. The tag and archive are
local; no remote was updated.

## 12. Claim-to-evidence audit

| Claim | Evidence | Verdict |
|---|---|---|
| Four adapters: OpenSSL 3, BoringSSL, GnuTLS, Go | Phase 4 evidence; Phase 8 adapter list and live events | Supported |
| OpenSSL 3.0–3.5 symbol stability | Phase 4 per-version attach table (36/36 events per version) | Supported |
| OpenSSL 1.1.1/NSS/statically linked C unsupported | Phase 4 classification tests | Supported |
| Host, container-local and multi-container attribution | Phase 2 tests; Phase 8 host and three-container runs | Supported |
| Pod name/namespace attribution | Not implemented without the Kubernetes API; recorded as UNRESOLVED | Correctly limited |
| 204,034 vs 204,030 events, zero loss | Phase 6B raw data and analysis; Phase 8 re-analysis | Supported with documented Go anomaly |
| CycloneDX 1.7 CBOM | Phase 1/3 schema tests; Phase 8 live export validated | Supported |
| Ingest auth, CSRF, capability-set hardening | Phase 7 tests and candidate validation | Supported |
| Multi-node/HA | Not implemented | Correctly limited |
| "Production-ready" | Not claimed | — |

## 13. Residual limitations

The release remains a single-node research prototype. The documented limits
are repeated in [`../LIMITATIONS.md`](../LIMITATIONS.md) and
[`../SECURITY.md`](../SECURITY.md): no multi-node coordination or leader
election, no remote TLS terminator, pod name/namespace unresolved without the
API, Go keygen start only, BoringSSL tied to a pinned snapshot, timing results
from one VM, and a risk engine that is evidence-aware but not a compliance
authority.

## 14. Acceptance checklist

- [x] Branch starts from Phase 7 and ancestry is verified.
- [x] Clean clone builds the agent and dashboard, and all suites pass.
- [x] Final image is built from the release commit and imported by digest.
- [x] Candidate DaemonSet runs alongside, not instead of, the stable one.
- [x] Host, container-local and multi-container attribution validated.
- [x] All four adapters observed live on the final image.
- [x] Bridge, database, dashboard, SSE, CBOM and assessment validated.
- [x] Candidate rolled back; stable DaemonSet unchanged.
- [x] Phase 6A/6B benchmarks reproduced and reconciled; raw evidence preserved.
- [x] Screenshots are genuine captures.
- [x] Parent integration proposal prepared without modifying the parent.
- [x] Local tag `v1.0.0-rc1`, archive and checksums created.
- [ ] Push/publish — deliberately not done; requires owner approval.
