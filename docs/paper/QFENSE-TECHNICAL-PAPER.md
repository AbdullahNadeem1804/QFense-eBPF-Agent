# QFense: Runtime Cryptographic Observability and Post-Quantum Readiness Evidence for Linux and Kubernetes

**Author:** Abdullah Nadeem
**Version:** `v1.0.0-rc1` (research release candidate)
**Date:** 30 November 2026
**Artifact:** <https://github.com/AbdullahNadeem1804/QFense-eBPF-Agent>

## Abstract

Post-quantum migration programmes need to know which cryptographic algorithms
are actually executed, in which process, from which library object, and inside
which container. File- and package-level scanners answer a different question:
which cryptographic code exists. This paper presents QFense, a single-node
research system that observes supported key-generation calls with eBPF uprobes,
carries event-time process, library and cgroup identity into a delivery
pipeline, produces a versioned evidence-aware risk assessment and exports a
CycloneDX 1.7 Cryptography Bill of Materials (CBOM). Four adapters cover
OpenSSL 3, BoringSSL, GnuTLS and Go's `crypto` package. In the validated
environment, 204,030 key-generation events were expected across 120 paired
trials and 204,034 were observed, with zero measured event loss and zero
reported ring-buffer drops; the four surplus events were extra Go
`crypto/ecdsa.GenerateKey` entry records and remain unexplained. Short-burst
paired measurements show a +54.7% elapsed-time cost for a 2,000-key EC
workload and a +12.8% cost for three concurrent containers, while RSA
measurements are dominated by key search. The system is deliberately
conservative: it does not infer a key size, scheme, usage or container identity
that the evidence does not contain, and it reports insufficient evidence as
`UNRESOLVED`. QFense is not a production-hardened product; the paper states the
validated scope, the security assumptions and the unsupported cases explicitly.

## 1. Introduction

Cryptographic inventories are usually built statically. A scanner walks a
filesystem, container image or source tree and records the libraries it finds.
That answers *presence*. It does not answer *execution*: a library may be
installed and never used, a short-lived process may generate a key and exit
before the next scan, and the same library may be mapped from the host or from
a container-local copy with a different file identity. Migration planning needs
the runtime view as well as the static view, and it needs to keep the two
distinguishable rather than merging them into a single optimistic inventory.

QFense explores one specific runtime question: can a CO-RE eBPF agent observe
supported key-generation operations, preserve enough identity to attribute them
after the fact, and convert the observations into standard-format evidence
without overstating what was seen? The release evaluated here (`v1.0.0-rc1`) is
the result of eight incremental phases: sensor, provenance, identity,
correlation, additional adapters, risk assessment, performance measurement,
security hardening, and this release audit.

The contributions reported here are engineering and evaluation contributions:

- a working multi-library uprobe sensor with per-event identity and lifecycle
  semantics, including an explicit unsupported path;
- an event-time container-attribution pipeline that reports `UNRESOLVED`
  instead of guessing after a cgroup disappears;
- a CycloneDX 1.7 CBOM exporter and a static/runtime correlation tool that
  preserve unknown values;
- a versioned, explainable risk model separated from observation; and
- a reproducible paired-trial evaluation with retained raw data and a clean
  single-node Kubernetes validation.

We do not claim that runtime cryptographic observability is a new idea, and we
do not claim priority for any individual mechanism. Section 4 compares the
approach with static scanners, general-purpose eBPF tracers and earlier
dynamic-instrumentation systems, and Section 17 states what the evaluation does
not establish.

## 2. Problem statement and requirements

The target question is: *for a supported key-generation call, what was
executed, by which process, from which mapped object, in which workload, and
what can that observation support?*

This decomposes into requirements used to drive the implementation:

| ID | Requirement |
|---|---|
| R1 | Observe key generation in live processes, including processes that exit quickly. |
| R2 | Identify the mapped cryptographic object, not merely a library name on disk. |
| R3 | Preserve process identity across PID reuse. |
| R4 | Resolve container identity from the event-time cgroup, or report it unresolved. |
| R5 | Distinguish intent, start and outcome where the library ABI permits it. |
| R6 | Reject malformed or unversioned events rather than storing partial data. |
| R7 | Keep observation and judgement separate, with a versioned and reproducible assessment. |
| R8 | Export a schema-valid standard CBOM without inventing unobserved properties. |
| R9 | Remain attributable when the delivery path is interrupted. |
| R10 | Run with the smallest privilege set that the validated kernel accepts. |
| R11 | Provide reproducible tests, raw data and deployment manifests. |
| R12 | State unsupported cases and limitations as part of the result. |

## 3. Background

### 3.1 The post-quantum transition

Shor's algorithm gives a polynomial-time quantum solution to integer
factorisation and discrete logarithms, which undermines RSA, finite-field
Diffie–Hellman and elliptic-curve schemes at sufficiently large quantum scale
[1]. Grover's algorithm gives a quadratic speed-up for unstructured search,
which motivates larger symmetric keys but is not the primary driver for
asymmetric migration [2]. NIST has standardised ML-KEM (FIPS 203), ML-DSA
(FIPS 204) and SLH-DSA (FIPS 205) [3–5], and NIST IR 8547 describes the
transition away from quantum-vulnerable algorithms [6]. Mosca's work on
migration urgency frames the "harvest now, decrypt later" risk: traffic
recorded today may be decrypted after a future quantum computer exists, so the
migration clock starts before the machine exists [7].

A migration programme therefore needs an inventory that distinguishes
algorithm families, and it needs to know where quantum-vulnerable key
generation is still happening. This is the practical motivation for runtime
cryptographic observability. It is not a claim that observation alone makes a
system compliant.

### 3.2 CBOM and SBOM formats

CycloneDX defines a Bill of Materials format and, in recent versions, a
cryptography extension describing algorithms, certificates, protocols and
related assets [8]. The CycloneDX community has also published Cryptography BOM
guidance and tooling, including the `cbomkit` project [9]. Software Bill of
Materials practice is summarised by the NTIA minimum-elements work [10] and
related US policy [11]. QFense targets CycloneDX 1.7 JSON and validates its
output against the vendored official schema rather than a hand-written
approximation.

The important design constraint is semantic honesty. CycloneDX algorithm
properties include a family, primitive, mode, padding and parameter set. A
runtime probe on OpenSSL observes a generic name such as `RSA` or `EC`; it does
not observe `RSASSA-PSS` versus `RSAES-OAEP`, a key size, a curve or a usage.
Emitting those values would make the document look more complete while making
it less true. QFense therefore emits only the exact observed string and marks
the primitive `unknown` when the mapping is not exact.

### 3.3 eBPF, uprobes and CO-RE

eBPF is an in-kernel virtual machine with a verifier and bounded program
classes; XDP is one well-known use of the same machinery for packet processing
[12]. Uprobes are dynamic probes on userspace instruction addresses, documented
in the kernel tracing documentation [13]. A uprobe can read function arguments
and return values, subject to architecture-specific register access and the
verifier's safety rules. CO-RE (compile once – run everywhere) relocates
structure access against the running kernel's BTF, which allows one compiled
object to run on multiple kernels with BTF [14].

Two properties matter for this work. First, attaching to a userspace object
requires identifying the mapped file, not a path string; a path can be
overmounted, replaced or shared. Second, perf-event based uprobes are subject
to `perf_event_paranoid` and capability checks, so the deployment privilege
model is part of the design rather than an afterthought.

### 3.4 Kubernetes identity

A container's identity at event time is best represented by its cgroup. The
kernel's `bpf_get_current_cgroup_id()` returns an opaque 64-bit ID that can be
resolved through the cgroup filesystem while the cgroup exists. After the
container exits, the ID may no longer resolve. Kubernetes also exposes pod UID,
namespace and pod name, but mapping host events to those values is not always
possible from the cgroup alone. QFense preserves the raw `cgroup_id` and
reports unresolved pod fields as `UNRESOLVED`, rather than falling back to a
reusable PID.

## 4. Related work and gap analysis

This is a targeted comparison with representative systems, not a systematic
review. The categories below are the ones that matter for the requirement set;
absence of a citation is not evidence that no other system does something
similar.

**Static composition analysis and SBOM generators.** `cdxgen` [15], Syft [16]
and `cbomkit` [9] inventory components from images, filesystems, manifests and
source. They are strong at coverage and weak at execution: a library that is
present but unused looks the same as one that generated a key five minutes ago.
They also cannot, in general, resolve an event-time container or process
identity. QFense does not replace them; its correlation tool consumes their
output and reports drift.

**General-purpose eBPF tracers.** bpftrace, BCC tools and similar frameworks
provide uprobe and tracepoint programmability [17]. They can be scripted to
count calls or print arguments. They generally do not provide a versioned event
contract, event-time container attribution, durable delivery, a risk model or a
CBOM. QFense can be seen as a specialised, product-shaped application of the
same kernel primitives; the novelty, if any, is in the contract and the
evidence discipline, not in the primitive.

**Runtime security and observability agents.** Commercial and open-source
agents observe process, network and file activity at scale. They are typically
optimised for broad telemetry and detection, not for algorithm-level key
generation semantics or CycloneDX export. They also tend to require a backend
and a production deployment that this release does not attempt.

**Dynamic instrumentation frameworks.** `perf`, SystemTap and DTrace provide
userspace probing in different ecosystems. They share the fundamental
capability, but not the CO-RE deployment model, the Kubernetes identity path or
the conservative CBOM mapping evaluated here.

**Gap.** Across the reviewed categories, we did not find an openly available
system that combines (a) supported multi-library key-generation uprobes,
(b) event-time container attribution that survives process exit, (c) a
versioned event and assessment contract, and (d) schema-validated CycloneDX 1.7
export with explicit unknowns, in a reproducible single-node package. That is a
statement about the reviewed sources at the time of writing, not a proof of
novelty. A systematic review and a feature-by-feature comparison against
commercial products would be required before any stronger claim.

## 5. Design goals and threat model

The design goals are:

1. Observe execution, not just presence.
2. Preserve event-time identity.
3. Never fabricate an unobserved value.
4. Keep sensor, delivery, control plane and analysis separable.
5. Make claims reproducible from committed code and raw data.
6. Fail closed on authentication and input validation.

The threat model assumes that workload code is untrusted, kernel code is
trusted, agent log output is untrusted input to the bridge, the network between
bridge and dashboard may be hostile, and a static scanner's output may be
incomplete or wrong. The agent itself is trusted but constrained: it receives a
small capability set, a read-only root filesystem, no service-account token and
no network listener. The full asset and boundary table is in
`docs/SECURITY.md`.

Out of scope: multi-tenant isolation, a hostile node administrator, kernel
compromise, side-channel attacks on the cryptographic operations themselves,
and production certificate or traffic analysis. QFense observes metadata; it
does not read key material.

## 6. Architecture

The system has four separable layers:

```text
workloads (host + containers)
        │  crypto API calls
        ▼
kernel uprobes + BPF maps + 1 MiB ring buffer
        │  JSON lines on stdout
        ▼
bridge: schema validation, cgroup→container, retry, spool, checkpoint
        │  POST /api/v1/ingest
        ▼
Flask control plane: SQLite, risk engine, SSE, CBOM export
        │
        ├── browser dashboard
        ├── correlation.py (static CBOM vs runtime)
        └── CycloneDX 1.7 CBOM
```

The agent discovers processes and mapped objects through `/proc/<pid>/maps`,
verifies object identity through `/proc/<pid>/map_files`, and attaches once per
unique device/inode. It does not attach by path name. Each adapter declares
the symbols it requires; if a required symbol is absent, that object is
reported unsupported and no offset is guessed. Go binaries are discovered
through `/proc/<pid>/exe` because they do not map `libcrypto`.

The bridge is a separate process so that the sensor has no network or database
dependency. It validates every line against the exact schema version, resolves
the event-time cgroup to a container when possible, retries transient failures,
spools undeliverable events, and checkpoints the Kubernetes log stream. The
control plane deduplicates on `event_id`, so replay after a restart is safe.

## 7. Instrumentation method

### 7.1 Adapter contract

An adapter is a small module with:

- a name and a set of required/optional symbols;
- an ELF classification check;
- a set of uprobe/uretprobe attachments;
- a mapping from probe arguments to algorithm/context state; and
- a lifecycle description.

The agent resolves symbol virtual addresses to file offsets using the ELF
symbol table of the exact mapped object. Offsets are never committed to source
and never reused across objects. This is the main defence against silently
attaching to the wrong function after a library update.

### 7.2 Supported libraries

| Adapter | Identity / lifecycle | Emitted events | Status |
|---|---|---|---|
| OpenSSL 3 | `EVP_PKEY_CTX_new_from_name`, `EVP_PKEY_generate` entry/return | context, started, success/failure | validated 3.0.2–3.5.5 |
| BoringSSL | `EVP_PKEY_CTX_new_id`, `EVP_PKEY_keygen` entry/return | context, started, success/failure | validated on one pinned shared object |
| GnuTLS | `gnutls_privkey_generate2` entry/return | context+started at entry, success/failure at return | validated 3.7.3 |
| Go `crypto` | ELF symbol table: `crypto/{ecdsa,rsa,ed25519,ecdh}` GenerateKey | started only | validated Go 1.27.4 static binary |

OpenSSL 1.1.1 is explicitly unsupported because it lacks the provider API used
for algorithm identification. NSS is unsupported. Statically linked C crypto has
no mapped shared object to discover. A stripped Go binary has no symbol table
and produces no events.

### 7.3 Algorithm state

OpenSSL and BoringSSL expose the algorithm name at context creation and at key
generation. The agent keeps a per-process context map so the name can be
attached to the start and outcome events. This map is process-keyed; concurrent
generation of different algorithms in one process can therefore
cross-contaminate the name. GnuTLS combines context and start in one call. Go
emits entry-only events because goroutine stacks can move and a return probe may
observe a stale stack, so QFense does not claim a Go outcome.

### 7.4 Event schema

Events are versioned JSON with strict `additionalProperties: false` schemas.
Version 1.0 carries basic provenance; 1.1 adds `tgid`/`tid`,
`process_start_time_ns`, `process_identity`, library device/inode and
container/pod fields; 1.2 adds `implementation` and `probe`. The required
fields and the validation rules are documented in `docs/EVENT-SCHEMA.md`.
Malformed events are rejected by both the bridge and the control plane and are
never partially stored.

## 8. Event-time identity and container attribution

Every event carries `pid`, `tgid`, `tid`, `process_start_time_ns`,
`process_identity` (`pid:start_time`), `cgroup_id`, `library_dev`,
`library_ino` and `library_path`. `process_identity` prevents PID reuse from
merging two different processes. `library_dev`/`library_ino` identify the
mapped object; `library_path` is a representative path and is explicitly not a
unique key.

The bridge resolves `cgroup_id` by scanning the cgroup filesystem for a
matching ID and extracting the container component. If the cgroup no longer
exists, the event keeps the observed `cgroup_id` and reports the container as
`UNRESOLVED`. Legacy events without a `cgroup_id` use `/proc/<pid>/cgroup` as a
fallback, which is weaker and is documented as such. Pod UID, namespace and pod
name remain `UNRESOLVED` for host events; this is a pre-existing limitation, not
a claim that they were resolved.

## 9. Delivery, persistence and control plane

The bridge treats agent output as untrusted. It parses JSON, validates the
schema, enriches identity, and POSTs to `/api/v1/ingest` with a bearer token.
Transient failures retry with exponential backoff; persistent failures are
spooled to a private directory (0700 directory, 0600 files). The spool is
bounded (10,000 events by default) and flushed on startup and periodically. Log
checkpoints record the last delivered position per pod/container, with a small
overlap window; duplicates are removed by the `event_id` unique index.

The control plane is a Flask application with SQLite. It authenticates ingest
with a bearer token and the dashboard with a password session, enforces CSRF on
state-changing cookie requests, rate-limits failed logins, bounds request size
and SSE subscribers, and sets restrictive security headers. It applies the risk
engine, stores the raw event and the full assessment, and streams new events
over Server-Sent Events. `/healthz` and `/readyz` are public and expose no
secrets. The database and its WAL/SHM files are chmod 0600; migrations create a
pre-migration backup and are additive.

## 10. Risk assessment model

The risk engine is a pure-Python package independent of Flask. It normalises an
event or a sequence, classifies the algorithm family and its quantum exposure,
matches a versioned rule, computes a deterministic confidence from named
factors, and attaches a recommendation. The ruleset has an ID, version and
hash, and the exact ruleset is recorded in every assessment so a historical
assessment can be reproduced rather than reinterpreted by newer rules.

The active rules cover context-only, started-without-outcome, failed key
generation, successful Shor-vulnerable generation, successful post-quantum
generation, symmetric/digest inconsistency, unknown family, unsupported action,
conflicting evidence, and verified weak parameters. The severities are
algorithm-level: HIGH for a confirmed successful generation of a
Shor-vulnerable family, MEDIUM for an unresolved started operation, LOW for a
reported failure or weak evidence, INFO for intent or a post-quantum
observation, and UNKNOWN for insufficient or conflicting evidence.

Confidence is ordinal, not a probability. It combines evidence strength,
sequence completeness, identity resolution, parameter observation,
classification certainty, conflict penalty and any rule-specific cap. A
successful RSA/EC generation with no observed parameter lands at medium
confidence because the algorithm-level claim is strong while the parameters and
usage are unknown. The engine does not map generic `RSA`/`EC` to a scheme or key
size, does not report a post-quantum observation as safe, and does not claim a
probability of compromise.

## 11. CBOM export and static/runtime correlation

`GET /export-cbom` selects up to the 50 most recent successful key-generation
rows, emits one `cryptographic-asset` component per row, and validates the
document against the official CycloneDX 1.7 schema. A validation failure
returns HTTP 500 rather than an invalid BOM. Only exact family-name matches are
mapped to a CycloneDX family; everything else keeps `primitive = unknown` and
the exact observed string in a property.

Correlation compares a static CBOM with runtime events over a supplied time
window and labels each component `MATCHED`, `STATIC_ONLY`, `RUNTIME_ONLY`,
`VERSION_MISMATCH`, `ALGORITHM_MISMATCH` or `UNRESOLVED`. `MATCHED` requires
explicit identity; algorithm-name overlap alone is insufficient. `STATIC_ONLY`
means "not observed in this window", not "unused". Without a window it becomes
`UNRESOLVED`. In the Phase 3 controlled fixture the engine reached precision
1.00 and recall 1.00; with the real companion scanner, which emitted no library
version or runtime identity, it produced zero matches and nine unresolved
components instead of manufacturing links. That result is a finding about the
static/runtime interface, not a correlation failure.

## 12. Implementation and compatibility

The agent is C with libbpf, compiled with clang for the BPF object and gcc for
the loader. The runtime image is Ubuntu 22.04 plus `libbpf0`, `libelf1` and
`zlib1g`; there is no compiler or package manager in the image. The Python
control plane targets 3.10+ and uses bounded dependency ranges with
security-fixed minimums.

Validated compatibility: Ubuntu 22.04.5, kernel 5.15.0-204-generic with BTF,
x86_64, K3s v1.37.2+k3s1, Docker 29.1.3, clang 14.0.0, libbpf 0.5.0 and
bpftool 5.15.224. Other x86_64 Linux 5.15+ distributions with BTF and libbpf
≥ 0.5 should build but are not validated. ARM64 is not validated because the
probe argument access is x86_64-specific. Windows and macOS are unsupported.

## 13. Experimental methodology

Performance was measured in two campaigns. Phase 6A established the paired
design on a WSL2 VM. Phase 6B repeated and expanded it on the release VM with
ten pairs per workload, randomised pair order, one warm-up per mode, and raw
CSV/JSON output retained in the repository. Baseline is the workload without
the agent; agent mode is the same workload with the loader attached. Elapsed
time is measured by the workload. Event loss is expected key-generation events
minus observed workload events. Observation latency is log-delivery latency,
not eBPF program duration. Loader CPU is read in 10 ms scheduler ticks, which is
coarse for short workloads. Ring-buffer drops are reported by the loader.

The workloads cover OpenSSL EC and RSA, a high-volume EC burst, BoringSSL and
GnuTLS dense runs, mixed Go crypto, a Go container, a mixed host run and three
simultaneous containers. Ingest, SSE and recovery were measured separately with
a bridge replay of 2,000 schema-valid events per trial. The raw data is in
`benchmarks/phase6a/raw` and `benchmarks/phase6b/raw`; historical data was not
deleted or overwritten during this release audit.

## 14. Results: instrumentation and event accounting

Across 120 agent trials, 204,030 key-generation events were expected and
204,034 were observed, with zero measured loss and zero reported ring-buffer
drops. The four surplus events were extra Go `crypto/ecdsa.GenerateKey` entry
events: three in `container_go` trials and one in a `go_high` trial. A focused
ID-preserving rerun reproduced the overcount once (102 events, 102 distinct
event IDs, 22 ECDSA entries against 21 expected, zero drops). Because the IDs
are distinct and the database has a unique index, this is separate emission
rather than duplicated storage or replay. The cause is not root-caused. It is
an overcount, not loss, and it is reported as an open anomaly.

Lifecycle behaviour was consistent: agent start to first attachment took
144–151 ms across adapters; stop to exit took 136–628 ms including drain and log
collection; three containers started within 188 ms and stopped and were removed
within 1.115 s. In the multi-container workload all events were attributed to
the correct container ID.

The capability result is summarised as:

| Capability | Status | Evidence |
|---|---|---|
| OpenSSL 3 host keygen observation | VALIDATED | Phase 4/6B/8 |
| OpenSSL 3 container-local observation | VALIDATED | Phase 6B/8 |
| BoringSSL keygen observation | VALIDATED (one pinned object) | Phase 4/6B |
| GnuTLS keygen observation | VALIDATED (3.7.3) | Phase 4/6B |
| Go keygen entry observation | VALIDATED (Go 1.27.4, unstripped) | Phase 4/6B |
| Event-time container attribution | VALIDATED | Phase 2/6B/8 |
| Host pod/namespace attribution | PARTIALLY IMPLEMENTED (`UNRESOLVED`) | Phase 2 |
| OpenSSL 1.1.1 | UNSUPPORTED | Phase 4 |
| NSS | UNSUPPORTED | Phase 4 |
| Static C crypto | UNSUPPORTED | Phase 4 |
| TLS cipher-suite / traffic analysis | PLANNED, not implemented | — |
| Multi-node aggregation | PLANNED, not implemented | — |

## 15. Results: performance

Phase 6B medians of ten pairs (selected rows):

| Workload | Expected events | Paired Δ | Overhead | Observed | Loss |
|---|---:|---:|---:|---:|---:|
| 200 EC P-256 | 600 | +2.36 ms | +40.2% | 6,000 | 0 |
| 2,000 EC burst | 6,000 | +23.54 ms | +54.7% | 60,000 | 0 |
| 20 RSA-2048 | 60 | −137 ms | noise | 600 | 0 |
| 1,800 BoringSSL | 1,800 | +4.76 ms | +27.2% | 18,000 | 0 |
| 1,800 GnuTLS | 1,800 | +8.71 ms | +27.6% | 18,000 | 0 |
| mixed host, 4,800 events | 4,800 | +14.20 ms | +55.8% | 48,000 | 0 |
| three containers, 4,800 events | 4,800 | +9.86 ms | +12.8% | 48,000 | 0 |

The EC result is the clearest per-call cost: the probe fires three times per
key generation and the operation itself is short, so the relative overhead is
large. RSA is dominated by key search and the negative median is noise, not a
speed-up. Dense BoringSSL/GnuTLS runs show a large percentage on a small
absolute base. Three simultaneous containers add about 10 ms for 4,800 events
and preserve attribution. Across the campaign the ring buffer did not report a
drop.

The delivery path is the bottleneck, not the sensor: bridge replay of 2,000
events per trial ran at about 81–82 events/s from 2,000 to 5,000 events, with
zero loss and a +1.48% baseline/agent difference that is noise. This is a
property of the Flask development server plus SQLite implementation and is not
a production capacity claim.

## 16. Results: security hardening and deployment

The validated candidate removes `privileged: true`, `hostNetwork`, the writable
root filesystem, the default service-account token and all capabilities except
`BPF`, `PERFMON`, `SYS_ADMIN`, `SYS_PTRACE`, `DAC_OVERRIDE` and
`DAC_READ_SEARCH`. It keeps root inside the container because this kernel
rejects `bpf_object__probe_loading()` and host `perf_event_open()` for a
non-root UID even with the same capabilities. `CAP_SYS_ADMIN` is required
because `perf_event_paranoid` blocks host uprobes without it. Removing it
produced `uprobe perf_event_open() failed: Permission denied`; a non-root UID
produced `bpf_object__probe_loading(): Operation not permitted`.

Ingest and dashboard authentication are separate; a bearer token cannot read
events and a dashboard session does not bypass a configured token. CSRF, login
rate limiting, a 1 MiB body limit, strict schemas, parameterized SQL, private
files and restrictive headers were tested. `pip-audit` reported no known
vulnerabilities for the bounded Python requirements at release time. The image
was not scanned for OS-layer CVEs because no scanner was available in the
validated environment; this is stated as a residual risk rather than implied
coverage.

The final Kubernetes validation deployed a separate candidate DaemonSet beside
the stable one, verified the exact image digest, startup, adapter attachment,
host and container-local capture, three-container attribution, database
delivery, dashboard and CBOM export, then rolled the candidate back. The stable
deployment was not overwritten.

## 17. Threats to validity and limitations

The evaluation is single-node and short-burst. Ten pairs show large effects but
do not give tight confidence intervals on noisy RSA and Go workloads. Absolute
numbers vary by up to roughly 2× between sessions; paired deltas are the
transferable result. Loader CPU is coarse. Observation latency is log delivery,
not probe duration. Ring-buffer drops are silent if they occur, so loss is
measured against exact expected counts rather than inferred from loader stats
alone. The SSE burst did not exceed the consumer drain rate, so bounded-queue
drops were not exercised. No independent reproduction has been performed; the
release provides a clean-checkout procedure and raw data for one.

Instrumentation coverage is deliberately narrow: only key generation in four
supported libraries, not signing, verification, encryption, key derivation or
TLS cipher-suite negotiation. Key size, curve, scheme and usage are not
observed. OpenSSL context state is process-keyed, so concurrent different
algorithms can cross-contaminate the name. Go is entry-only. Static C crypto,
NSS, OpenSSL 1.1.1 and stripped Go binaries are unsupported. Host pod and
namespace fields are unresolved. The bridge/dashboard path caps at about
81–82 events/s in this implementation. The agent needs root and
`CAP_SYS_ADMIN` on this kernel, with unconfined seccomp/AppArmor profiles; that
is a residual risk, not a hardening claim. There is no mTLS, no image signing,
no SLSA provenance, no HA and no multi-tenant isolation. Flask's development
server is used; it is not a production TLS terminator.

The literature comparison in Section 4 is targeted, not systematic. We did not
find a system with the same combination in the reviewed sources, but that is
not proof of novelty. A product-by-product feature comparison and a systematic
review remain future work.

## 18. Reproducibility and release process

The release is built from a tagged commit with committed source and tests. The
agent is rebuilt from the running kernel's BTF; generated artifacts are not
committed. A clean clone is built, tested and exercised with the same commands
documented in `docs/REPRODUCIBILITY.md`. The container image is built from the
release commit, imported into the node's containerd store, and identified by
digest in the release manifest. Source archives are produced with `git archive`
and checksummed outside the repository. The Kubernetes validation uses a
separate candidate DaemonSet and records the exact image ID, pod security
context, logs and rollback.

The release does not push to a remote, publish an image or create a tag until
the acceptance tests pass. The published evidence index distinguishes
VALIDATED from TESTED and from PLANNED, and the release notes repeat the known
limitations. This is intentional: a release that overstates its evidence is
worse than a smaller release that is accurate.

## 19. Conclusion and future work

QFense shows that a CO-RE eBPF agent can observe supported key-generation
operations, preserve event-time identity, deliver the observations reliably in
a single-node Kubernetes environment, and export standard-format evidence
without inventing unobserved facts. The measured event accounting and the
deliberate `UNRESOLVED` semantics are the core result. The system is not a
production product: it is single-node, narrowly instrumented, dependent on
elevated privileges on the validated kernel, and limited by the delivery path
and by what the library ABIs expose.

Future work, in priority order: (1) root-cause the extra Go ECDSA entry event;
(2) add key-parameter observation where the ABI permits it without guessing,
and a policy layer that consumes verified parameters; (3) broaden adapters to
signing/verification and TLS negotiation; (4) replace Flask/SQLite with a
bounded production service and add mTLS; (5) generate, test and ship a minimal
seccomp/AppArmor profile; (6) multi-node aggregation; and (7) an independent
reproduction and a systematic comparison with static scanners and commercial
runtime agents.

## References

[1] P. W. Shor, "Algorithms for quantum computation: discrete logarithms and
factoring," *Proceedings 35th Annual Symposium on Foundations of Computer
Science*, 1994, pp. 124–134. doi:10.1109/SFCS.1994.365700.

[2] L. K. Grover, "A fast quantum mechanical algorithm for database search,"
*Proceedings of the 28th Annual ACM Symposium on Theory of Computing*, 1996,
pp. 212–219. doi:10.1145/237814.237866.

[3] National Institute of Standards and Technology, *Module-Lattice-Based
Key-Encapsulation Mechanism Standard*, FIPS 203, August 2024.

[4] National Institute of Standards and Technology, *Module-Lattice-Based
Digital Signature Standard*, FIPS 204, August 2024.

[5] National Institute of Standards and Technology, *Stateless Hash-Based
Digital Signature Standard*, FIPS 205, August 2024.

[6] National Institute of Standards and Technology, *Transition to
Post-Quantum Cryptography Standards*, NIST IR 8547 (initial public draft),
2024.

[7] M. Mosca, "Cybersecurity in an era with quantum computers: will we be
ready?," *IEEE Security & Privacy*, vol. 16, no. 5, pp. 38–41, 2018.
doi:10.1109/MSP.2018.3761723.

[8] OWASP Foundation, *CycloneDX Specification 1.7*, 2025.
<https://cyclonedx.org/specification/overview/>

[9] CycloneDX / IBM Research, *cbomkit: Cryptography Bill of Materials
toolkit*. <https://github.com/cbomkit/cbomkit>

[10] National Telecommunications and Information Administration, *The
Minimum Elements for a Software Bill of Materials (SBOM)*, 2021.

[11] The White House, *Executive Order 14028: Improving the Nation's
Cybersecurity*, 2021.

[12] T. Høiland-Jørgensen et al., "The eXpress Data Path: Fast Programmable
Packet Processing in the Operating System Kernel," *Proceedings of the 14th
International Conference on emerging Networking EXperiments and Technologies
(CoNEXT)*, 2018, pp. 54–66. doi:10.1145/3281411.3281443.

[13] The Linux Kernel documentation, *Uprobe-tracer: Uprobe-based Event
Tracing*, `Documentation/trace/uprobetracer.rst`.

[14] The Linux Kernel documentation, *BPF CO-RE (Compile Once – Run
Everywhere)*, `Documentation/bpf/llvm_reloc.rst` and related BPF
documentation.

[15] OWASP Foundation, *cdxgen: CycloneDX generator*.
<https://github.com/CycloneDX/cdxgen>

[16] Anchore, *Syft: a CLI tool and library for generating SBOMs*.
<https://github.com/anchore/syft>

[17] bpftrace project, *bpftrace: High-level tracing language for Linux*.
<https://github.com/bpftrace/bpftrace>

[18] Google, *BoringSSL*. <https://boringssl.googlesource.com/boringssl/>

[19] OpenSSL Project, *OpenSSL 3.0 Documentation*.
<https://docs.openssl.org/3.0/>

[20] GnuTLS Project, *GnuTLS Reference Manual*.
<https://www.gnutls.org/manual/>

[21] The Go Project, *Package crypto/ecdsa*, *crypto/rsa*, *crypto/ed25519*,
*crypto/ecdh* documentation. <https://pkg.go.dev/crypto>

[22] Kubernetes Authors, *Kubernetes Documentation: DaemonSet, Pod Security
Standards, Downward API*. <https://kubernetes.io/docs/>

[23] Open Container Initiative, *OCI Image Format Specification v1.1*, 2023.

[24] OpenSSF, *SLSA: Supply-chain Levels for Software Artifacts v1.0*, 2023.

[25] Internet Engineering Task Force, *RFC 8446: The Transport Layer Security
(TLS) Protocol Version 1.3*, 2018.
