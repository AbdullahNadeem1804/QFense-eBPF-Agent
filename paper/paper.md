---
title: 'QFense: Runtime Cryptographic Observability and CBOM Generation for Linux and Kubernetes'
tags:
  - eBPF
  - post-quantum cryptography
  - CycloneDX
  - CBOM
  - Kubernetes
  - observability
  - Go
  - Python
authors:
  - name: Abdullah Nadeem
    # Uncomment and fill before submission. JOSS requires a valid ORCID iD.
    # orcid: 0000-0002-1825-0097
    affiliation: 1
affiliations:
  - name: Independent researcher
    index: 1
date: 2 December 2026
bibliography: paper.bib
---

# Summary

Post-quantum migration programmes need an inventory of the cryptography that is
actually invoked, not only the cryptography that is installed. QFense is a
single-node research tool that observes cryptographic key-generation events at
runtime on Linux and Kubernetes, attributes each event to a container using
identity captured at event time, and exports the result as a CycloneDX 1.7
[@cyclonedx] Cryptography Bill of Materials (CBOM) together with an
evidence-aware risk assessment.

Observation is performed by a CO-RE eBPF agent written in C and built on
libbpf [@libbpf]. The agent attaches uprobes to the cryptographic libraries a
process has actually mapped and emits schema-validated JSON events. A Python
bridge performs authenticated, idempotent ingest into SQLite; a Flask dashboard
serves the event stream over Server-Sent Events and exposes CBOM and assessment
endpoints. Four adapters are implemented: OpenSSL 3, BoringSSL, GnuTLS and Go
`crypto`.

QFense is deliberately conservative about identity. The cgroup identifier is
read inside the probe, so a container that exits before the log is shipped is
still attributed correctly, and a reused PID resolves to `UNRESOLVED` rather
than to a guess. Parameters that were not observed — key size, scheme, usage —
are reported as unobserved instead of being inferred from a package manifest.

# Statement of need

Existing CBOM tooling is predominantly static: it scans an image, package
manifest or binary and reports the cryptographic libraries and algorithms that
are present. Static inventories answer "what could run", and they do so well
enough to be useful for procurement and for finding dead dependencies. They do
not answer "what did run, where, and with which parameters", which is the
question that drives migration sequencing: a library that is installed but
never invoked is not the same migration risk as a short-lived key-generation
process inside one container of a shared pod.

Runtime observation is also difficult to combine with static results in a
trustworthy way. Scanners and runtime probes disagree, and reconciling them
requires per-event identity that survives process exit, plus explicit handling
of the cases where identity cannot be resolved. QFense addresses that
reconciliation problem for a documented subset of Linux and Kubernetes, and
measures the cost of doing so.

The target users are researchers working on post-quantum migration measurement
and cryptographic-agility metrics, and practitioners who need runtime evidence
to complement a static CBOM. QFense is intended as a reproducible baseline for
those studies, including studies that show where runtime observation is blind.

# State of the field

Static CBOM generation is an active area: Syft [@syft], cdxgen [@cdxgen] and
cbomkit [@cbomkit] generate CycloneDX inventories, and recent work such as
BF-CBOM [@bfcbom] compares multiple generators and shows that their outputs
diverge. Complementary work examines the CycloneDX object model [@hess2026] and
the trust boundary implied by self-reported CBOM metadata. On the runtime side,
eBPF has been used for TLS and crypto observability, but published tools
generally do not expose event-time container attribution together with an
evidence-aware CBOM.

QFense does not claim to be the first runtime crypto observability tool, nor the
first CBOM generator. Its contribution is the combination of event-time
attribution, per-library evidence boundaries, explicit unresolved-identity
handling, and a measured single-node deployment that others can reproduce.
Where a static scanner is the right tool, QFense is designed to be used
alongside it rather than to replace it.

# Software design

The repository is split along the trust boundary:

- `core-agent/` — C, libbpf, CO-RE. One probe set per library, a small
  registry, and a loader that resolves per-object symbol offsets from the
  mapped object rather than from build-time assumptions.
- `bridge.py` — authenticated ingest, schema validation, retry spool, and pod
  log checkpoints.
- `qfense_schema.py`, `correlation.py`, `cbom.py` — schema v1.2, static/runtime
  correlation with four explicit outcomes, and CycloneDX 1.7 export.
- `risk_engine/` — versioned rules and an explainable confidence value.
- `deploy/` — DaemonSets for the stable and release-candidate configurations.

Design decisions are recorded in `docs/SCHEMA_DECISIONS.md`, and unsupported
cases are enumerated in `docs/COMPATIBILITY.md` and `docs/LIMITATIONS.md`
rather than being silently ignored. The agent requires `CAP_BPF`,
`CAP_PERFMON`, `CAP_SYS_ADMIN`, `CAP_SYS_PTRACE`, `CAP_DAC_OVERRIDE` and
`CAP_DAC_READ_SEARCH`; it runs unprivileged with respect to the host otherwise.

# Research impact statement

QFense was validated end to end on a single-node K3s cluster. A three-container
workload produced 6,891 ingested events with unique identifiers and zero
measured loss; the exported CBOM validated against the CycloneDX 1.7 schema
with 50 components. Paired-trial benchmarks report the per-workload cost of
observation, for example +54.7% for a dense 2,000-key OpenSSL workload and
+12.8% for three containers, together with the event accounting for a 204,030
event campaign.

These measurements, the benchmark harness and the archived release are the
reproducible materials on which comparative studies can build. The author uses
QFense in ongoing work on runtime-versus-static CBOM reconciliation; at the
time of writing there are no external adopters to report. The explicit
`UNRESOLVED` and `unobserved_parameters` semantics are designed to make the
tool usable as a baseline in studies that measure where runtime observation is
blind, rather than to overstate coverage.

# AI usage disclosure

Generative AI tools (OpenCode with a large language model) were used to assist
with code drafting and refactoring, documentation, and editing of this
manuscript. All AI-assisted output was reviewed, tested and validated by the
author, who made the problem-framing, architectural and design decisions. All
benchmark and event-accounting numbers reported here were produced by executing
the software and its test harness, not generated by AI.

# Acknowledgements

The author thanks the maintainers of libbpf, CycloneDX and the OpenSSL,
BoringSSL and GnuTLS projects. No external funding was received.

# References
