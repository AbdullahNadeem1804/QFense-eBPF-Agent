# QFense eBPF Agent

**Runtime cryptographic observability and post-quantum readiness evidence for Linux and Kubernetes.**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![eBPF: CO-RE](https://img.shields.io/badge/eBPF-CO--RE%20libbpf-orange.svg)](https://docs.kernel.org/bpf/libbpf/)
[![CBOM: CycloneDX 1.7](https://img.shields.io/badge/CBOM-CycloneDX%201.7-orange.svg)](https://cyclonedx.org/)
[![Release: v1.0.0-rc1](https://img.shields.io/badge/release-v1.0.0--rc1-blue.svg)](docs/RELEASE-NOTES-v1.0.0-rc1.md)

QFense observes supported cryptographic key-generation operations at runtime
with eBPF uprobes, associates each event with event-time process, library and
container identity, and turns the observations into an evidence-aware risk
assessment and a CycloneDX 1.7 CBOM. It is a research prototype: the release
documents exactly what was implemented, tested and validated, and what was not.

> **Status:** `v1.0.0-rc1`, a single-node research release candidate. It is not
> a production-hardened multi-tenant product. See
> [Security assumptions](docs/SECURITY.md),
> [Limitations](docs/LIMITATIONS.md) and
> [Phase 8 evidence](docs/evidence/PHASE8.md).

## What QFense does

Static SCA/CBOM scanners inventory cryptography at rest. They cannot see which
algorithms are actually invoked by a running process, which dynamically loaded
library is used, or which container performed the operation. QFense adds a
runtime layer:

1. a CO-RE C agent attaches uprobes to the exact mapped OpenSSL 3, BoringSSL,
   GnuTLS or Go object and emits structured JSON for context creation, keygen
   start and keygen outcome where the ABI permits it;
2. a Python bridge validates the event contract, resolves the event-time
   `cgroup_id` to a container, and delivers events to the control plane with
   retry, a durable spool and per-pod log checkpoints;
3. a Flask/SQLite control plane applies a versioned, evidence-aware risk engine,
   stores the observation, streams it over SSE, and exports a schema-valid
   CycloneDX 1.7 CBOM;
4. `correlation.py` compares a static CBOM with runtime observations and labels
   matched, static-only, runtime-only and unresolved components without
   inventing identity.

QFense is deliberately conservative. A generic OpenSSL name such as `RSA` is
never expanded into an unobserved scheme or key size. A post-quantum family
observation is not reported as "safe" or "compliant". An event whose cgroup has
already disappeared is reported as `UNRESOLVED`, not guessed from a reused PID.

## Architecture

```mermaid
flowchart LR
  subgraph Workloads["Linux workloads / containers"]
    O["OpenSSL 3 libcrypto"]
    B["BoringSSL libcrypto"]
    G["GnuTLS libgnutls"]
    GO["Go static executable"]
  end

  subgraph Kernel["Linux kernel"]
    P["uprobe programs"]
    RB["BPF ring buffer"]
    CM["algorithm / context maps"]
  end

  subgraph Agent["CO-RE agent (DaemonSet, hostPID)"]
    D["library discovery<br/>/proc maps + map_files"]
    E["event encoder<br/>schema v1.2 JSON"]
  end

  subgraph Control["Control plane"]
    BR["bridge<br/>validate, attribute, spool"]
    DB["Flask API<br/>SQLite + risk engine"]
    CB["CBOM exporter<br/>CycloneDX 1.7"]
    UI["dashboard<br/>SSE + login"]
  end

  O --> P
  B --> P
  G --> P
  GO --> P
  P --> RB
  CM --> P
  RB --> E
  D --> P
  E -->|"stdout JSON"| BR
  BR -->|"POST /api/v1/ingest"| DB
  DB --> UI
  DB --> CB
```

A larger description, component responsibilities and trust boundaries are in
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Instrumentation support

| Source | Identity rule | Lifecycle emitted | Evidence status |
|---|---|---|---|
| OpenSSL 3 | `EVP_PKEY_CTX_new_from_name` + `EVP_PKEY_generate` | context, start, success/failure | validated 3.0.2–3.5.5 |
| BoringSSL | `CBS_get_asn1` + `EVP_PKEY_CTX_new_id` + `EVP_PKEY_keygen` | context, start, success/failure | validated on one pinned shared-object snapshot |
| GnuTLS | `gnutls_privkey_generate2` | context+start at entry, success/failure at return | validated 3.7.3 |
| Go `crypto` | ELF + `crypto/{ecdsa,rsa,ed25519,ecdh}.GenerateKey` | start only | validated Go 1.27.4 static binary |
| OpenSSL 1.1.1 | no provider API | none | explicitly unsupported |
| NSS | no adapter | none | unsupported |
| statically linked C crypto | no mapped shared object | none | unsupported |

The full version, symbol and ABI matrix — including the fact that offsets are
resolved per object and are never stored in source — is in
[docs/COMPATIBILITY.md](docs/COMPATIBILITY.md).

## Quick start (single node)

Prerequisites: Linux 5.15+ with BTF, Docker, K3s or another Kubernetes
distribution, `kubectl`, Python 3.10+, and the build toolchain listed in
[docs/INSTALL.md](docs/INSTALL.md).

```bash
git clone https://github.com/AbdullahNadeem1804/QFense-eBPF-Agent.git
cd QFense-eBPF-Agent
git checkout v1.0.0-rc1

# 1. build the CO-RE agent (generates vmlinux.h from the running kernel)
make -C core-agent

# 2. build and import the runtime image
docker build -t qfense-core:v1.0.0-rc1 core-agent
docker save qfense-core:v1.0.0-rc1 | \
  docker run --rm -i --privileged \
    -v /run/k3s/containerd/containerd.sock:/run/k3s/containerd/containerd.sock \
    -v /usr/local/bin/k3s:/k3s:ro ubuntu:22.04 \
    /k3s ctr -a /run/k3s/containerd/containerd.sock -n k8s.io images import -

# 3. deploy
export KUBECONFIG="$HOME/.kube/config"
kubectl apply -f deploy/phase8/daemonset-v1.0.0-rc1.yaml
kubectl get pods -n kube-system -l app=qfense-agent

# 4. create credentials and run the control plane
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python3 web_dashboard.py --init-token
python3 web_dashboard.py --hash-password
export QFENSE_INGEST_TOKEN_FILE="$HOME/.qfense/ingest.token"
export QFENSE_DASHBOARD_PASSWORD_HASH='<hash from above>'
python3 web_dashboard.py

# 5. in another terminal, start the bridge
python3 bridge.py --ingest-token-file "$HOME/.qfense/ingest.token"

# 6. generate a workload
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048
```

Open <http://127.0.0.1:5000>, sign in, and inspect the live event stream and
`/export-cbom`. The complete 17-step clean-install reproduction, including
container and multi-library workloads, is in
[docs/REPRODUCIBILITY.md](docs/REPRODUCIBILITY.md).

## Documentation

| Document | Contents |
|---|---|
| [Architecture](docs/ARCHITECTURE.md) | components, data flow, trust boundaries |
| [Installation](docs/INSTALL.md) | prerequisites, kernel/BTF checks, clean install |
| [Build](docs/BUILD.md) | agent, image, reproducible build flags |
| [Deployment](docs/DEPLOYMENT.md) | Docker, DaemonSet, stable/candidate rollout, rollback |
| [Configuration](docs/CONFIGURATION.md) | environment variables and CLI flags |
| [API](docs/API.md) | HTTP endpoints, authentication, payloads, errors |
| [Event schema](docs/EVENT-SCHEMA.md) | v1.0/v1.1/v1.2 contracts and persistence |
| [CBOM](docs/CBOM.md) | CycloneDX 1.7 export and honesty rules |
| [Risk engine](docs/RISK-ENGINE.md) | rules, severity, confidence, recommendations |
| [Correlation](docs/CORRELATION.md) | static/runtime drift semantics |
| [Performance](docs/PERFORMANCE.md) | Phase 6A/6B methodology and results |
| [Compatibility](docs/COMPATIBILITY.md) | library, kernel, architecture matrix |
| [Security](docs/SECURITY.md) | assumptions, capabilities, threat model |
| [Limitations](docs/LIMITATIONS.md) | known unsupported and partial cases |
| [Troubleshooting](docs/TROUBLESHOOTING.md) | common failures and diagnostics |
| [Reproducibility](docs/REPRODUCIBILITY.md) | 17-step clean-checkout demonstration |
| [Demo and screenshots](docs/DEMO.md) | recording script and evidence checklist |
| [Paper](docs/paper/QFENSE-TECHNICAL-PAPER.md) | technical paper with references |
| [Parent integration](docs/PARENT-INTEGRATION.md) | submodule proposal for the QFense suite |
| [Phase 8 evidence](docs/evidence/PHASE8.md) | final audit, test totals, release status |

Phase evidence for the underlying work is indexed in
[docs/evidence/README.md](docs/evidence/README.md).

## Performance summary

Phase 6A (baseline) and Phase 6B (expanded) used paired trials, raw CSVs and a
pre-registered analysis. Selected validated results:

| Workload | Paired cost | Event loss | Notes |
|---|---:|---:|---|
| 2,000 × EC P-256 (OpenSSL 3) | +23.5 ms, +54.7% | 0 | densest OpenSSL case |
| 6,000-event OpenSSL burst | +23.5 ms | 0 | 90k events/s, 1 MiB ring buffer |
| 1,800 × BoringSSL | +4.8 ms, +27.2% | 0 | dense run |
| 1,800 × GnuTLS | +8.7 ms, +27.6% | 0 | dense run |
| 20 × RSA-2048 | −0.14 s (noise) | 0 | key search dominates |
| three containers, 4,800 events | +9.9 ms, +12.8% | 0 | all events attributed |
| 204,030 expected events | — | 0 lost; 4 extra Go entry events | open anomaly |

These are short-burst, single-VM results. Relative cost is workload-dependent
and the RSA negative median is noise, not a speed-up. Full tables, raw data and
threats to validity are in [docs/PERFORMANCE.md](docs/PERFORMANCE.md) and
[docs/evidence/PHASE6A.md](docs/evidence/PHASE6A.md) /
[docs/evidence/PHASE6B.md](docs/evidence/PHASE6B.md).

## Security posture

The Phase 7 candidate removes `privileged: true`, `hostNetwork`, the writable
root filesystem, the default service-account token and all capabilities except
`BPF, PERFMON, SYS_ADMIN, SYS_PTRACE, DAC_OVERRIDE, DAC_READ_SEARCH`. The
container still runs as root internally because this kernel rejects
`bpf_object__probe_loading()` and host `perf_event_open()` for a non-root UID
even with the same capabilities. The dashboard and ingest path are
authenticated, CSRF-protected and bounded; secrets are 0600; the spool is 0700.

Read [docs/SECURITY.md](docs/SECURITY.md) before deploying. The release does
**not** claim production hardening, mTLS, image signing or multi-tenant
isolation.

## Known limitations

- x86_64 Linux only; other architectures are not validated.
- OpenSSL algorithm state is process-keyed, so concurrent generation of
  different algorithms in one process can cross-contaminate the name.
- Go uses entry probes only; no success/failure outcome is available.
- Static-linked C crypto, NSS and stripped Go binaries are not supported.
- `namespace` and `pod_name` remain `UNRESOLVED` for host events; container
  identity is resolved from the event-time cgroup.
- Ring-buffer drops remain silent if they occur; loss is measured against
  expected workloads in the benchmarks.
- A rare extra Go ECDSA entry event is not root-caused.
- The dashboard uses Flask's development server; place it behind TLS and a
  production WSGI server for any shared deployment.
- No OS-layer container image CVE scan was performed in the validated
  environment; Python dependencies were audited with `pip-audit`.

The complete list, including accepted risks and future work, is in
[docs/LIMITATIONS.md](docs/LIMITATIONS.md).

## Release

- Version: `v1.0.0-rc1`
- Branch: `phase8-release`
- Release notes: [docs/RELEASE-NOTES-v1.0.0-rc1.md](docs/RELEASE-NOTES-v1.0.0-rc1.md)
- Changelog: [CHANGELOG.md](CHANGELOG.md)
- Evidence index: [docs/evidence/README.md](docs/evidence/README.md)

No artifact is pushed to GitHub or published automatically. The tag is created
only after the Phase 8 acceptance tests pass.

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
