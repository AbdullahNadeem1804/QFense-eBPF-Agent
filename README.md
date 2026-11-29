
# QFense eBPF Agent

> Runtime Cryptographic Observability and Post-Quantum Readiness for Kubernetes

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)
[![eBPF: CO-RE](https://img.shields.io/badge/eBPF-CO--RE%20libbpf-orange.svg)](https://ebpf.io/)
[![CBOM: CycloneDX 1.7 export](https://img.shields.io/badge/CBOM-CycloneDX%201.7%20export-orange.svg)](https://cyclonedx.org/)

## Overview

QFense is an open-source, Kubernetes-native eBPF agent for runtime cryptographic observability. It is designed to help identify cryptographic operations running inside Linux workloads and provide visibility into cryptographic assets that may need to be migrated to Post-Quantum Cryptography (PQC).

The project focuses on the **Harvest Now, Decrypt Later (HNDL)** threat, where attackers collect encrypted traffic today with the expectation of decrypting it using future quantum computing capabilities.

Traditional static analysis tools inspect source code, dependencies, and configuration files. However, they cannot reliably identify cryptographic operations occurring at runtime, especially when keys are generated dynamically or applications run inside containerized environments.

QFense addresses this visibility gap by using eBPF Uprobes to observe supported cryptographic operations at runtime, associate events with process and container metadata, and export a CycloneDX 1.7 schema-valid CBOM. Phase 4 instruments OpenSSL 3, BoringSSL, GnuTLS and Go's `crypto`/`crypto/tls` packages through modular adapters. Generic algorithm observations are not upgraded to a concrete scheme that was not observed.

The goal is to provide a runtime inventory of cryptographic activity across Kubernetes workloads and make PQC migration assessments more evidence-based.

---

## Architecture

QFense uses a decoupled architecture consisting of three main components:

1. **Sensor (eBPF and CO-RE C Agent)**

   A lightweight, precompiled C agent runs as a Kubernetes DaemonSet. It uses eBPF Uprobes through per-library adapters to instrument supported cryptographic libraries and Go key generation, captures events through a BPF Ring Buffer, and outputs structured JSON logs to `stdout`.

2. **Bridge (Python)**

   The Python bridge consumes Kubernetes agent logs, parses the JSON events, and resolves event-time `cgroup_id` values (with a legacy `/proc` fallback) to container IDs.

3. **Control Plane (Flask and SQLite)**

   The Flask control plane receives structured events, applies the evidence-aware risk engine, stores event data in SQLite, and exposes the information through a real-time web dashboard.

### Architecture Diagram

```text
                          ┌────────────────────────────────────────────────────────────┐
                          │                     User-Space Workloads                   │
                          │     OpenSSL • BoringSSL • GnuTLS • Go • Microservices       │
                          └───────────────────────┬────────────────────────────────────┘
                                                  │
                                                  ▼
                             Uprobe: libcrypto.so / libgnutls / Go exe
                                                  │
                                                  ▼
                          ┌────────────────────────────────────────────────────────────┐
                          │                       Linux Kernel                         │
                          │   ┌─────────────────────────┐   ┌────────────────────────┐ │
                          │   │ Semantic Context Map    │   │ BPF Ring Buffer        │ │
                          │   └────────────┬────────────┘   └────────────┬───────────┘ │
                          │                └──────────────┬──────────────┘             │
                          │                               ▼                            │
                          │                 CO-RE C Agent (DaemonSet)                  │
                          └───────────────────────────────┬────────────────────────────┘
                                                          │
                                                          ▼ (Structured JSON Logs)
                          ┌────────────────────────────────────────────────────────────┐
                          │                  QFense Control & UI Layer                 │
                          │  • Python Bridge (Parses JSON)                             │
                          │  • Container Attribution (/proc cgroup)                    │
                          │  • Evidence-Aware Risk Engine (INFO/MEDIUM/HIGH)           │
                          │  • CycloneDX 1.7 schema-valid CBOM                         │
                          │  • Live Server-Sent Events (SSE) dashboard                 │
                          └────────────────────────────────────────────────────────────┘
```

### Telemetry Pipeline

The runtime telemetry pipeline works as follows:

1. QFense attaches eBPF Uprobes through a modular adapter layer. Each adapter identifies its library or executable from real symbols and resolves offsets from the mapped object at attach time. OpenSSL 3 uses `EVP_PKEY_CTX_new_from_name` + `EVP_PKEY_generate`; BoringSSL uses `EVP_PKEY_CTX_new_id` + `EVP_PKEY_keygen`; GnuTLS uses `gnutls_privkey_generate2`; Go uses `crypto/{ecdsa,rsa,ed25519,ecdh}.GenerateKey` in the executable itself.
2. The CO-RE C agent captures relevant events in kernel space and writes them to a BPF Ring Buffer.
3. The agent reads events from the buffer and outputs structured JSON to `stdout`, which is available through Kubernetes container logs.
4. The Python bridge consumes these logs, parses the JSON payloads, and resolves the event-time `cgroup_id` to a container ID. Legacy events without a `cgroup_id` fall back to `/proc/<pid>/cgroup`.
5. The Flask control plane receives the events, applies the risk classification logic, stores the results, and streams updates to the dashboard using Server-Sent Events (SSE).

---

## Event Contract (v1.0 → v1.2)

Each emitted event carries a versioned, strictly validated contract:

| Field | Meaning |
|---|---|
| `schema_version` | `"1.2"` is emitted by the current agent. `"1.1"` (Phase 2 identity) and `"1.0"` (Phase 1) remain valid under their own schemas. Unversioned pre-Phase-1 events are stored as legacy version `"0"`. |
| `event_id` | Unique identifier for that emitted event. The three events from one RSA operation have three different IDs. |
| `event_type` | `0` context created, `1` keygen started, `2` keygen success, `3` keygen failure. |
| `action` | Human-readable enum: `Context Created`, `Keygen Started`, `Keygen Success`, `Keygen Failed`. |
| `pid` | Process identifier. The loader records the thread-group ID (`bpf_get_current_pid_tgid() >> 32`). |
| `proc` | Observed process name, e.g. `openssl`. |
| `cgroup_id` | Event-time `bpf_get_current_cgroup_id()` value. Persisted through additive migration 4 so attribution survives after the process or container exits. Legacy rows remain `NULL`. |
| `algo` | Observed algorithm string, e.g. `RSA` or `X25519`. Schemes are not inferred from generic names. |
| `operation_id` | Optional correlation identifier. It is kept separate from `event_id`; the loader does not observe one, so it does not invent one. |
| `timestamp_monotonic_ns` | `bpf_ktime_get_ns()` value: nanoseconds since boot. |
| `clock_domain` | `monotonic`; this value is not UTC and must not be rendered as a wall-clock time. |
| `source` | Sensor source, e.g. `host-core-agent` or `kubernetes-core-agent`. |
| `node` | Kubernetes node name from the Downward API (`spec.nodeName`), or the operator-supplied value for a host run. |
| `agent_instance` | Agent instance identity: pod UID in Kubernetes, or a boot/PID-derived value for a host run. |
| `implementation` | v1.2: the instrumentation adapter that produced the event (`openssl`, `boringssl`, `gnutls`, `go`, or `UNRESOLVED` if the attachment was already gone when the event drained). |
| `probe` | v1.2: the exact resolved symbol the uprobe was attached to, or `UNRESOLVED`. |
| `container` | Bridge-added attribution: a 12-character container ID, `Host Process`, or `UNRESOLVED`. Persisted as `container_id` and returned by the API. |

`docs/SCHEMA_DECISIONS.md` records the A/B/C decision for every required evidence
field, including fields that are deliberately represented indirectly (observed
symbol, event status) or not added to v1 (separate `tgid`, standalone
`evidence`).

Example from a real v1.2 event (Wrapped here for readability; the agent emits
one line):

```json
{"schema_version":"1.2","event_id":"agent-...-0","event_type":0,"action":"Context Created","pid":96489,"tgid":96489,"tid":96489,"proc":"bssl_poc","cgroup_id":6892,"algo":"RSA","timestamp_monotonic_ns":3748238342061,"clock_domain":"monotonic","source":"unknown","node":"unknown","agent_instance":"agent-...","process_start_time_ns":3748237296770,"process_identity":"96489:3748237296770","library_id":1,"library_path":"/tmp/opencode/libraries/libcrypto-boringssl.so","library_dev":64768,"library_ino":708520,"implementation":"boringssl","probe":"EVP_PKEY_CTX_new_id","container":"Host Process","container_id":"UNRESOLVED","pod_uid":"UNRESOLVED","namespace":"UNRESOLVED","pod_name":"UNRESOLVED"}
```

The current schema is `schemas/event-v1.2.schema.json`; v1.1 and v1.0 remain in
`schemas/`. `qfense_schema.py` enforces the selected version at both the bridge
and the API. A versioned event with a missing field, wrong type, unknown field,
invalid action or unsupported version is rejected rather than guessed.
Unversioned events from the still-deployed old agent are accepted for
compatibility and persisted with `schema_version = "0"`.

Persistence is idempotent: a partial unique index on `event_id` stores one row,
and a retry receives `{"status":"success","duplicate":true}`. Existing duplicate
rows are moved to `events_dedup_archive`, not deleted. `operation_id` remains a
separate column and is never substituted for `event_id`.

---

## Runtime Event Classification

One of the main design considerations in QFense is distinguishing between cryptographic intent and actual cryptographic execution.

A process requesting an algorithm context does not necessarily mean that a cryptographic key has been generated. Treating both events equally would introduce unnecessary alerts and inaccurate asset reporting.

Phase 5 separates the raw observation from the risk assessment. The agent and
bridge still produce the same events. The control plane normalizes each
observation, classifies the algorithm family, applies a versioned rule
catalogue, and stores an explainable assessment alongside the short `risk` and
`reason` projection. Full methodology, evidence and limitations:
[`docs/evidence/PHASE5.md`](docs/evidence/PHASE5.md).

| Observation | Severity | Reasoning |
|---|---|---|
| Context Created, no outcome | INFO | Intent only; no key material is indicated. |
| Keygen Started, no outcome | MEDIUM | Potential exposure is unresolved, not confirmed; confidence is capped at medium. |
| Keygen Failed | LOW | No usable key is indicated; a failure is not a security control. |
| Keygen Success, RSA/ECC/XDH/EdDSA/DH/DSA | HIGH | Algorithm-level quantum exposure (Shor). Key size, scheme, usage and lifetime are unobserved. |
| Keygen Success, ML-KEM/ML-DSA/SLH-DSA/FN-DSA | INFO | Post-quantum family observed. This is not a safety or compliance claim. |
| Unknown family, unsupported action, or conflicting evidence | UNKNOWN | The evidence does not support a direction; the assessment says why. |
| Verified weak key parameters | CRITICAL | Only when parameters arrive as separately verified evidence; the live agent does not observe them. |

Severity is an algorithm-level assessment of the observed operation, not an
exploit prediction. Confidence (high/medium/low/unknown) describes the strength
and completeness of the evidence for that claim; it is not a probability of
compromise. Every assessment carries its rule and ruleset versions, a ruleset
hash, per-factor confidence values, explicit unknowns, evidence references and a
migration or verification recommendation. Generic RSA key generation is never
expanded into a specific padding scheme or key size, and observing a
post-quantum algorithm does not establish compliance.

The active catalogue is available at `GET /api/v1/risk/rules`, and
`POST /api/v1/assess` returns an assessment for a raw event or an explicit
sequence without persisting it.

---

## Process and Container Attribution

The Python bridge uses event-time kernel metadata to associate cryptographic
events with their originating workloads.

Each v1 event carries the `cgroup_id` captured by the eBPF loader with
`bpf_get_current_cgroup_id()` at the moment of the event. The bridge maps that
ID to the matching cgroup directory under `/sys/fs/cgroup` and derives the
container identity from the path. Because the ID is captured in the kernel, the
mapping still works after a short-lived `openssl` process exits. The mapping is
also persisted in SQLite, so historical rows keep the ID that was observed at
event time.

The attribution logic handles these states:

- **Container Identified:** When the cgroup path maps to a container ID, QFense records the 12-character short form, such as `bc3589e20556`.
- **Host Process:** When the cgroup path is positively identified as a host systemd slice (for example `/user.slice/...` or `/system.slice/...`), it is identified as `Host Process`.
- **UNRESOLVED:** When the cgroup has already been removed, the cgroup format is not understood, or the event predates `cgroup_id`, attribution cannot be completed. QFense reports `UNRESOLVED` instead of assigning an incorrect container ID or guessing that the process is a host process.

The unresolved state is intentional. When an event carries a `cgroup_id`, the
bridge does not fall back to a possibly reused PID if that cgroup is gone; it
returns `UNRESOLVED`. Legacy events without a `cgroup_id` still use the
`/proc/<pid>/cgroup` lookup. The live evidence in
`docs/evidence/phase1/live-k8s/` shows a real container workload attributed to
`bc3589e20556` after the generating process had exited, and the same replay
returning `UNRESOLVED` after the pod cgroup was deleted.

---

## Multi-Library Instrumentation (Phase 4)

The current agent has four adapter modules under `core-agent/adapters/`:

| Adapter | Object | Identification | Observation |
|---|---|---|---|
| `openssl` | `libcrypto.so.3` | `EVP_PKEY_CTX_new_from_name` + `EVP_PKEY_generate` | context, start, outcome |
| `boringssl` | `libcrypto.so` | `CBS_get_asn1` + `EVP_PKEY_CTX_new_id` + `EVP_PKEY_keygen`, no provider constructor | context, start, outcome |
| `gnutls` | `libgnutls.so.30` | `gnutls_privkey_generate2` | context + start at entry, outcome at return |
| `go` | static executable | Go ELF plus `crypto/{ecdsa,rsa,ed25519,ecdh}.GenerateKey` symbols | start only |

Discovery uses `/proc/<pid>/maps` and verifies each object's `(st_dev, st_ino)`
through `/proc/<pid>/map_files`. One attachment covers every process mapping
that inode. The Go adapter scans `/proc/<pid>/exe` because a static Go binary
does not call `libcrypto.so`.

Offsets and symbol availability are resolved from the exact mapped object. They
are never assumed from a library version, and a missing symbol fails attachment
instead of being guessed. The full version matrix, symbol mapping, lifecycle
semantics and known limitations are in
[`docs/COMPATIBILITY.md`](docs/COMPATIBILITY.md); live evidence is in
[`docs/evidence/PHASE4.md`](docs/evidence/PHASE4.md).

Use `./loader --list-adapters` to list adapters, `--disable-adapter NAME` to
isolate one during testing, and `--classify PATH` to see how an ELF object is
identified without attaching.

---

## Runtime Monitoring

QFense captures cryptographic activity during execution and forwards the resulting events through the telemetry pipeline.

The following screenshot shows the Kubernetes agent logs, Python bridge processing, process attribution, and Flask dashboard.

![QFense Runtime Monitoring Pipeline](assets/kubernetes-pipeline.png)

---

## CycloneDX Cryptographic Bill of Materials

QFense aggregates detected cryptographic activity and exports a CycloneDX 1.7
CBOM that is validated against the official 1.7 JSON schema (vendored under
`schemas/cyclonedx/`) before it is returned. If validation fails, the endpoint
returns HTTP 500 instead of serving an invalid document.

The exporter is deliberately honest about what the sensor observed. OpenSSL
reports generic names such as `RSA` and `EC`; it does not report whether the
scheme is RSASSA-PSS, RSAES-OAEP or another variant. The CBOM therefore keeps the
exact observed string in a component property and emits
`algorithmProperties.primitive = "unknown"` without inventing an
`algorithmFamily`. Exact family names that are actually observed (for example
`ML-KEM`) are preserved. Key length is not inferred.

![QFense CycloneDX CBOM Output](assets/cbom-output.png)

---

## Working in Tandem with Static CBOM Scanners (e.g., PQCA `cbomkit`)

Static source-code and filesystem scanners (such as `cbomkit` or `QFense-CBOM-Scanner`) identify cryptographic libraries and dependencies present at rest, but cannot determine which algorithms are actually invoked in production or catch dynamically loaded crypto paths.

`QFense-eBPF-Agent` complements static CBOM tooling by generating a runtime CBOM export from kernel-level `uprobe` telemetry (validated against the CycloneDX 1.7 schema; see Current Limitations for observation gaps):
* **Validate Static Findings:** Confirm whether RSA or ECDSA context creation and key generation flagged on disk are actually observed at runtime. TLS cipher-suite negotiation is not instrumented in Phase 0.
* **Uncover Runtime Blind Spots:** Detect cryptographic operations executed by short-lived processes or unindexed binaries missed during static scans.
* **Prioritize PQC Remediation:** Focus post-quantum migration efforts on active, high-exposure cryptographic paths rather than unused dependencies.

### Phase 3: static/runtime correlation

`correlation.py` links a scanner CycloneDX CBOM to runtime observations and
classifies drift as `STATIC_ONLY`, `RUNTIME_ONLY`, `MATCHED`,
`VERSION_MISMATCH`, `ALGORITHM_MISMATCH` or `UNRESOLVED`. Matching requires
explicit library/pod/container identity; algorithm-name overlap alone is not
enough. Unknown versions are never invented, and `STATIC_ONLY` means "not
observed in the supplied window", not "unused".

```bash
python3 correlation.py \
  --static static-bom.json \
  --runtime events.jsonl \
  --window-start-ns 1000 --window-end-ns 2000 \
  --json correlation.json \
  --report correlation.md \
  --cyclonedx correlation.cdx.json
```

`--runtime` accepts JSON, JSONL or the dashboard SQLite database. The result
conforms to `schemas/correlation-v1.schema.json`. The current scanner emits no
versions or runtime identity, so a real baseline run is expected to be mostly
or entirely `UNRESOLVED`; `docs/evidence/PHASE3.md` records the measured
baseline and the controlled evaluation.


## Performance Benchmarking (Preliminary, Not Validated)

An early measurement compared one baseline run (agent disabled) with one active run (agent enabled) while generating 100 RSA-2048 keys with OpenSSL.

| Configuration | Observed execution time | Status |
|---|---:|---|
| Baseline (agent disabled) | 25.912s | Single run |
| Agent enabled | 25.047s | Single run |

**Status:** preliminary and not validated. A five-run median and a "< 1% overhead" claim appeared in an earlier version of this document, but the retained evidence contains only one run per configuration. No statistical claim can be made from that. Phase 6 will replace this section with at least 10 paired trials, raw CSV data, and median/mean/std/P95/CPU/RSS/lost-event measurements. This measurement covers host-level RSA key generation only; TLS handshakes and container workloads were not measured.

---

## Getting Started

### Prerequisites

The current implementation requires:

- Linux kernel 5.15 or later with BTF support (`/sys/kernel/btf/vmlinux`).
- A Kubernetes cluster (K3s is recommended for local testing).
- `kubectl` configured with access to the target cluster.
- Python 3 installed on the host running the control plane.
- OpenSSL 3 for the demonstration workload.
- Build tooling for the CO-RE agent: `clang`, `llvm`, `libbpf-dev`, `libelf-dev`, `zlib1g-dev`, `bpftool`, `gcc` and `make`.

### 0. Build the Agent From a Clean Checkout

The CO-RE object requires `vmlinux.h`, generated from the running kernel's BTF. The Makefile generates it automatically:

```bash
cd core-agent
make
```

This runs `bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h`, compiles `probe.bpf.c`, generates `probe.skel.h`, and links `loader`.

Build and import the runtime image. The DaemonSet uses `imagePullPolicy: Never`, so the image must exist on the node:

```bash
docker build -t qfense-core:v1 core-agent
docker save qfense-core:v1 -o /tmp/qfense-core-v1.tar
sudo k3s ctr images import /tmp/qfense-core-v1.tar
```

Importing an image into K3s requires root. If you cannot run that command, the agent will keep running the previously imported image; rebuild and reimport before expecting the new binary.

### 1. Deploy the eBPF Agent

Apply the Kubernetes DaemonSet with a kubeconfig your user can read:

```bash
export KUBECONFIG="$HOME/.kube/config"
kubectl apply -f daemonset.yaml
```

Verify that the agent pods are running:

```bash
kubectl get pods -n kube-system -l app=qfense-agent
```

### 2. Start the Flask Control Plane

On the host VM, open two separate terminals.

**Terminal 1: Start the dashboard**

```bash
python3 web_dashboard.py
```

**Terminal 2: Start the Python bridge**

```bash
python3 bridge.py
```

The bridge consumes the Kubernetes agent logs and forwards parsed events to the Flask control plane. It validates schema v1 events before sending, retries transient failures with exponential backoff, and keeps undeliverable events in a durable outbox (`~/.qfense/bridge-spool` by default). It flushes that outbox before streaming, after a stream exits and periodically while the stream is live; duplicate delivery is safe because the API deduplicates on `event_id`. The reconnect limit is a consecutive-failure budget: a stream that delivers events resets it.

A log-offset checkpoint is deliberately not implemented. A label-selected multi-pod `kubectl logs -f` stream has no stable per-stream offset, and event monotonic timestamps are not kubelet wall-clock times. A reconnect can therefore replay log lines; `event_id` deduplication is the final safety net.

Useful bridge options:

```bash
python3 bridge.py --kubeconfig ~/.kube/config \
  --max-retries 2 --reconnect-attempts 3 --spool-dir ~/.qfense/bridge-spool
```

### 3. Generate a Demonstration Event

Open a third terminal and execute an RSA-2048 key generation operation on the host VM:

```bash
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048
```

This generates a key and triggers the supported OpenSSL instrumentation.

Open the following URL to access the dashboard:

[http://localhost:5000](http://localhost:5000)

---

## Current Limitations

The current implementation has several limitations that are important to consider when evaluating its capabilities.

### 1. Static and Undiscovered Libraries

The host OpenSSL library is attached explicitly at startup. Other shared
libraries are discovered from `/proc/<pid>/maps`, so a container-local
`libcrypto.so.3`, BoringSSL or GnuTLS object is instrumented after a scan
interval. A library that is statically linked into an application has no mapped
shared object and is not discovered. Go is the exception: its adapter reads the
static executable directly.

### 2. Cryptographic Library Support

Supported and exercised in Phase 4:

- OpenSSL 3 (3.0.2 through 3.5.5)
- BoringSSL
- GnuTLS
- Go `crypto` and `crypto/tls` key generation

Explicitly unsupported: OpenSSL 1.1.1 (no provider API), stripped Go binaries
(no symbol table), and NSS (no adapter; no placeholder is registered).

Known limitations, including concurrent OpenSSL contexts in one process and the
entry-only Go lifecycle, are documented in
[`docs/COMPATIBILITY.md`](docs/COMPATIBILITY.md).

### 3. Privileged Execution

The Kubernetes agent currently requires:

- `hostPID: true`
- Privileged container access

These permissions are used for the current eBPF instrumentation approach and should be reviewed before deploying the agent in production environments.

### 4. Production Hardening

The current implementation is primarily intended for development, experimentation, and evaluation.

The following production-hardening components are not yet complete:

- Mutual TLS (mTLS) between the bridge and dashboard.
- Fine-grained Kubernetes RBAC.
- Container image signing and verification.
- Additional security controls for multi-node deployments.

---

## Roadmap

### Completed

- [x] eBPF Uprobes on OpenSSL 3 (`libcrypto.so`)
- [x] Phase 4 multi-library instrumentation: OpenSSL 3 stability matrix (3.0.2–3.5.5), BoringSSL, GnuTLS and Go `crypto/tls`
- [x] Phase 4 schema v1.2 (`implementation`, `probe`) with v1.0/v1.1 compatibility
- [x] Container-local shared-library discovery and per-inode attachment
- [x] Stripped Go binary rejection without guessing symbols
- [x] Context vs. Keygen semantic distinction
- [x] Kubernetes DaemonSet deployment
- [x] CO-RE migration using libbpf
- [x] Evidence-aware risk engine
- [x] Python-based Kubernetes log bridge
- [x] Flask dashboard with SSE event streaming
- [x] Phase 0 event provenance (`event_id`, monotonic timestamp, source, node, agent instance)
- [x] Phase 1 strict versioned event schema and validation
- [x] Phase 1 idempotent `event_id` persistence with additive duplicate archive
- [x] Phase 1 bridge retry/backoff, durable outbox and kubectl stream reconnection
- [x] Phase 1 bounded per-client SSE fan-out
- [x] Phase 1 event-time `cgroup_id` persistence and safe container attribution, validated on a live container workload
- [x] Phase 1 periodic spool flushing while a log stream is live
- [x] Phase 1 official CycloneDX 1.7 schema-valid CBOM export and validation
- [x] Phase 1 live DaemonSet rollout with Downward API provenance (`source`, `node`, `agent_instance`)
- [x] Phase 5 evidence-aware cryptographic risk intelligence (normalization, classification, versioned rules, confidence, recommendations, explainable assessments)

### Partial

- [ ] Static-linked C libraries — a statically linked OpenSSL, BoringSSL or GnuTLS has no mapped shared object to discover. Go static executables are supported separately.
- [ ] OpenSSL concurrent context tracking — the reference adapter keeps algorithm state per process to preserve Phase 0 behavior; concurrent generation of different algorithms from multiple threads is a documented limitation.

### Planned

- [ ] In-container library-loading (`openat`) event tracking for libraries mapped after discovery
- [ ] NSS and additional TLS implementations
- [ ] Centralized multi-node control plane (PostgreSQL/gRPC)

---

## Project Structure

```text
QFense-eBPF-Agent/
├── assets/
│   ├── kubernetes-pipeline.png
│   └── cbom-output.png
├── core-agent/
│   ├── adapters/             # OpenSSL, BoringSSL, GnuTLS and Go adapters
│   ├── probe.bpf.c           # all uprobe programs and BPF maps
│   ├── loader.c              # discovery, registry, identity, event JSON
│   ├── Makefile
│   └── Dockerfile
├── templates/
│   └── Flask HTML/JS templates
├── schemas/
│   ├── event-v1.schema.json
│   ├── event-v1.1.schema.json
│   ├── event-v1.2.schema.json  # Phase 4 adapter/probe contract
│   ├── assessment-v1.schema.json  # Phase 5 assessment contract
│   ├── correlation-v1.schema.json  # Phase 3 correlation result
│   └── cyclonedx/            # vendored official CycloneDX 1.7 schemas
├── tests/
│   ├── phase0/
│   ├── phase1/
│   ├── phase2/
│   ├── phase3/               # correlation fixtures, tests, evaluation
│   ├── phase4/               # schema, persistence and adapter identity tests
│   │   └── workloads/        # real OpenSSL/BoringSSL/GnuTLS/Go workloads
│   └── phase5/               # risk engine, confidence and integration tests
├── docs/
│   ├── COMPATIBILITY.md      # Phase 4 library/symbol/version matrix
│   └── evidence/PHASE4.md    # Phase 4 live evidence
├── risk_engine/              # Phase 5 evidence-aware risk intelligence
├── bridge.py
├── cbom.py
├── correlation.py
├── qfense_schema.py
├── daemonset.yaml
├── web_dashboard.py
└── README.md
```

---

## Contributing

Contributions, experiments, and bug reports are welcome.

Before submitting a pull request:

1. Test changes on a supported Linux environment.
2. Document any kernel or OpenSSL compatibility requirements.
3. Update the documentation when behavior changes.
4. Include relevant test results for changes affecting event collection or risk classification.
5. Keep changes consistent with the existing architecture.

---

## License

This project is licensed under the [MIT License](https://opensource.org/licenses/MIT).
