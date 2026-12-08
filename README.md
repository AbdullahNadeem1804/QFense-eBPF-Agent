# QFense eBPF Agent

**Runtime cryptographic observability and post-quantum readiness evidence for Linux and Kubernetes.**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.24933403.svg)](https://doi.org/10.5281/zenodo.24933403)
[![eBPF: CO-RE](https://img.shields.io/badge/eBPF-CO--RE%20libbpf-orange.svg)](https://docs.kernel.org/bpf/libbpf/)
[![CBOM: CycloneDX 1.7](https://img.shields.io/badge/CBOM-CycloneDX%201.7-orange.svg)](https://cyclonedx.org/)
[![Release: v1.0.0-rc1](https://img.shields.io/badge/release-v1.0.0--rc1-blue.svg)](docs/RELEASE-NOTES-v1.0.0-rc1.md)

QFense attaches CO-RE eBPF uprobes to the crypto libraries your containers
actually load, records every supported key-generation event **at the moment it
happens**, resolves the event to a container from the event-time cgroup, and
turns the stream into an evidence-aware risk assessment and a CycloneDX 1.7
CBOM.

It is a research prototype. This README states exactly what was implemented,
measured and validated — and what was not.

This repository is the **eBPF Agent**, one engine of the
[QFense suite](https://github.com/AbdullahNadeem1804/QFense). The suite also
contains a static CBOM scanner and QFense Trace, which is licensed separately.

## Why it exists

Static scanners tell you which crypto libraries are **installed**. PQC migration
needs to know which cryptography actually **runs**, in which container, with
which algorithm, and how confident you are allowed to be about it.

QFense answers that for a supported, documented slice of Linux and Kubernetes:

- **Runs, not installed.** OpenSSL 3, BoringSSL, GnuTLS and Go `crypto` key
  generation observed live through uprobes.
- **Event-time identity.** `cgroup_id` is captured in the probe, so a container
  that exits before the log is shipped is still attributed correctly.
- **Evidence, not guesses.** Key size, scheme and usage that were not observed
  are exported as `unobserved_parameters`, and unresolved identity stays
  `UNRESOLVED` instead of being inferred.
- **Auditable output.** A CycloneDX 1.7 CBOM plus a versioned, explainable risk
  assessment with an explicit confidence value.

## What it looks like

The dashboard is live: SSE-streamed events, per-container attribution, risk
assessments and CBOM export from the same SQLite store the bridge writes.

![QFense dashboard: live event stream, container attribution and risk levels](docs/evidence/phase8/screenshots/03-live-dashboard.png)

The validated end-to-end run behind that screenshot:

| Check | Result |
|---|---|
| Workload | OpenSSL + BoringSSL + GnuTLS across 3 containers |
| Ingested rows | **6,891**, all with unique `event_id` |
| Event loss | **0** |
| CBOM | CycloneDX 1.7, **50 components**, schema-valid |
| Risk | RSA `HIGH`, confidence **0.604**, missing parameters listed |
| Deployment | K3s single node; stable DaemonSet untouched |

![Dashboard, bridge log and raw event stream side by side](assets/live-capture-host.png)

*Host-level capture from the validation campaign: dashboard, bridge output and
the raw event stream in one window. Events whose container cannot be resolved
show `UNRESOLVED` — that is the designed behaviour, not a failure.*

## Architecture

```mermaid
flowchart LR
  K["kernel<br/>uprobes"] --> A["core-agent<br/>CO-RE, 4 adapters"]
  A -->|schema-validated JSON| B["bridge.py<br/>auth, retry spool"]
  B --> S[("SQLite")]
  S --> D["web_dashboard.py<br/>Flask, SSE, CSRF"]
  S --> C["cbom.py<br/>CycloneDX 1.7"]
  S --> R["risk_engine<br/>versioned rules + confidence"]
```

Details: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md),
[docs/EVENT-SCHEMA.md](docs/EVENT-SCHEMA.md),
[docs/CORRELATION.md](docs/CORRELATION.md).

## Instrumentation support

| Library | Probes | What is reported |
|---|---|---|
| OpenSSL 3 | context create, keygen start, keygen result | algorithm, key size when observed, success/failure |
| BoringSSL | 4 probes on one pinned shared-object snapshot | algorithm family, keygen lifecycle |
| GnuTLS | 2 probes | algorithm family, keygen lifecycle |
| Go `crypto` | entry probes | keygen **start only** — no outcome |

Explicitly **unsupported** and reported as such: OpenSSL 1.1.1, NSS,
statically linked C crypto, stripped Go binaries. See
[docs/COMPATIBILITY.md](docs/COMPATIBILITY.md).

## Quick start (single node)

Prerequisites: x86_64 Linux with BTF, kernel headers, clang/LLVM, libbpf,
Docker, and a single-node Kubernetes (K3s is what was validated).

```bash
git clone https://github.com/AbdullahNadeem1804/QFense-eBPF-Agent
cd QFense-eBPF-Agent

# 1. build the CO-RE agent (generates vmlinux.h from the running kernel)
make -C core-agent

# 2. build and import the runtime image
docker build -t qfense-core:v1.0.0-rc1 core-agent
# import into the container runtime your kubelet uses, e.g.:
docker save qfense-core:v1.0.0-rc1 | \
  docker run --rm -i -v /run/k3s/containerd/containerd.sock:/run/k3s/containerd/containerd.sock \
    -v /usr/local/bin/k3s:/k3s:ro ubuntu:22.04 \
    /k3s ctr -a /run/k3s/containerd/containerd.sock -n k8s.io images import -

# 3. deploy the release DaemonSet
export KUBECONFIG="$HOME/.kube/config"
kubectl apply -f deploy/phase8/daemonset-v1.0.0-rc1.yaml
kubectl get pods -n kube-system -l app=qfense-agent

# 4. create credentials and run the control plane
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python3 web_dashboard.py --init-token
python3 web_dashboard.py --hash-password      # prints a scrypt:... hash
export QFENSE_INGEST_TOKEN_FILE="$HOME/.qfense/ingest.token"
export QFENSE_DASHBOARD_PASSWORD_HASH='<hash from above>'
python3 web_dashboard.py                      # http://127.0.0.1:5000

# 5. in another terminal, start the bridge
python3 bridge.py --ingest-token-file "$HOME/.qfense/ingest.token"

# 6. generate a workload (see docs/DEMO.md)
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048
```

The full, verified sequence — including the 17 acceptance steps, credential
handling and rollback — is [docs/REPRODUCIBILITY.md](docs/REPRODUCIBILITY.md)
and [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

## CBOM and risk output

A real component from the release audit's `docs/evidence/phase8/cbom.json`
(50 components, schema-valid). Note the description: the algorithm family was
not observed, so it is not invented.

```json
{
  "type": "cryptographic-asset",
  "name": "process-669838-cgroup-43970f619503",
  "description": "Observed algorithm string 'X25519' from a QFense keygen event.
                  The concrete CycloneDX algorithm family and scheme were not
                  observed, so they are intentionally not inferred.",
  "cryptoProperties": {
    "assetType": "algorithm",
    "algorithmProperties": { "primitive": "unknown", "cryptoFunctions": ["keygen"] }
  },
  "properties": [
    { "name": "qfense:observed-algorithm", "value": "X25519" },
    { "name": "qfense:source", "value": "kubernetes-core-agent" }
  ]
}
```

```bash
curl -s -u admin:"$QFENSE_PASSWORD" \
  http://127.0.0.1:5000/api/v1/cbom > qfense-cbom.json
python3 -m jsonschema -i qfense-cbom.json schemas/cyclonedx/bom-1.7.schema.json
```

Every component carries the library identity observed at runtime. Properties
record what was and was not seen; nothing is filled in from a package manifest.
See [docs/CBOM.md](docs/CBOM.md) and [docs/RISK-ENGINE.md](docs/RISK-ENGINE.md).

## Client report

`qfense assess` renders the stored evidence as a single self-contained HTML
report: summary, algorithms observed at runtime, container attribution,
recommendations, evidence appendix and limitations. The HTML prints to PDF from
a browser.

```bash
python3 report.py --db qfense.db --client "Acme" --out acme-report.html
# or
./qfense assess --db qfense.db --namespace staging --out staging-report.html
```

See [docs/REPORT.md](docs/REPORT.md) for flags and the engagement workflow.

## Performance

Paired trials, ten per workload, same VM, agent attached vs. not attached.
Relative cost is workload-dependent; the absolute numbers are not the result.

| Workload | Paired cost | Event loss |
|---|---:|---:|
| 2,000 × EC P-256 (OpenSSL 3) | +23.5 ms, +54.7% | 0 |
| 6,000-event OpenSSL burst (90k ev/s) | +23.5 ms | 0 |
| 1,800 × BoringSSL | +4.8 ms, +27.2% | 0 |
| 1,800 × GnuTLS | +8.7 ms, +27.6% | 0 |
| 20 × RSA-2048 | −0.14 s (noise) | 0 |
| 3 containers, 4,800 events | +9.9 ms, +12.8% | 0 |
| 204,030 expected events | — | 0 lost, 4 extra Go entry events |

Full tables, raw CSVs and threats to validity:
[docs/PERFORMANCE.md](docs/PERFORMANCE.md).

## Validated status

| Area | Status |
|---|---|
| CO-RE attach, per-object offsets, schema-valid JSON | VALIDATED |
| Event-time container attribution, reused PID → UNRESOLVED | VALIDATED |
| Static/runtime correlation (4 outcomes, precision/recall 1.0 on controlled set) | VALIDATED |
| Four adapters, schema v1.2 | VALIDATED (with per-library evidence limits) |
| Risk engine, versioned rules, `/api/v1/assess` | VALIDATED (heuristic, not compliance) |
| Ingest auth, dashboard auth/CSRF, hardened DaemonSet, rollback | VALIDATED on one node |
| Clean-clone reproduction: 18 suites, 904 tests, same image digest | VALIDATED |
| Multi-node/HA, remote TLS terminator | PLANNED |
| Kernels other than 5.15.0-204 | PLANNED |

Status vocabulary and per-phase evidence:
[docs/evidence/PHASE8.md](docs/evidence/PHASE8.md),
[docs/evidence/README.md](docs/evidence/README.md).

## Security posture

The Phase 7 DaemonSet drops `privileged`, `hostNetwork`, the writable root
filesystem, the service-account token and all capabilities except
`BPF, PERFMON, SYS_ADMIN, SYS_PTRACE, DAC_OVERRIDE, DAC_READ_SEARCH`. The
container still runs as root internally because this kernel rejects probe
loading and host `perf_event_open()` for non-root UIDs even with the same
capabilities. The dashboard and ingest path are authenticated, CSRF-protected
and bounded; secrets are `0600`.

Read [docs/SECURITY.md](docs/SECURITY.md) before deploying. This release does
not claim production hardening, mTLS, image signing or multi-tenant isolation.

## Known limitations

- x86_64 only; one validated kernel (5.15.0-204).
- OpenSSL algorithm state is process-keyed: concurrent generation of different
  algorithms in one process can cross-contaminate the reported name.
- Go reports keygen entry only, with no success/failure outcome.
- Static-linked C crypto, NSS and stripped Go binaries are not supported.
- `pod_name`/`namespace` stay `UNRESOLVED` without a Kubernetes API lookup;
  the container ID is resolved from the event-time cgroup.
- Ring-buffer drops are not signalled per event; loss is measured against
  expected workloads.
- One rare extra Go ECDSA entry event is not root-caused.
- The dashboard uses Flask's development server; put it behind TLS and a
  production WSGI server for any shared deployment.
- No OS-layer image CVE scan was performed; Python deps were audited with
  `pip-audit`.

Complete list: [docs/LIMITATIONS.md](docs/LIMITATIONS.md).

## Documentation

| Document | Contents |
|---|---|
| [docs/INSTALL.md](docs/INSTALL.md) | prerequisites and build |
| [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) | Kubernetes, bridge, dashboard |
| [docs/DEMO.md](docs/DEMO.md) | reproducible live demo |
| [docs/REPRODUCIBILITY.md](docs/REPRODUCIBILITY.md) | 17-step clean install |
| [docs/API.md](docs/API.md) | ingest, assess, CBOM, SSE |
| [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md) | supported / unsupported |
| [docs/paper/QFENSE-TECHNICAL-PAPER.md](docs/paper/QFENSE-TECHNICAL-PAPER.md) | technical paper draft |
| [docs/evidence/](docs/evidence/) | per-phase evidence and raw logs |

## Release

- Version: `v1.0.0-rc1` (annotated tag, immutable)
- Branch: `main` (released via PR from `phase8-release`)
- Release notes: [docs/RELEASE-NOTES-v1.0.0-rc1.md](docs/RELEASE-NOTES-v1.0.0-rc1.md)
- Changelog: [CHANGELOG.md](CHANGELOG.md)
- Image digest: `sha256:98655a0b…56a5`

## Citation

```bibtex
@misc{qfense2026,
  author       = {Nadeem, Abdullah},
  title        = {QFense: Runtime Cryptographic Observability and Post-Quantum
                  Readiness Evidence for Linux and Kubernetes},
  year         = {2026},
  version      = {v1.0.0-rc1},
  howpublished = {Open-source research release},
  url          = {https://github.com/AbdullahNadeem1804/QFense-eBPF-Agent}
}
```

## License

MIT. See [LICENSE](LICENSE).
