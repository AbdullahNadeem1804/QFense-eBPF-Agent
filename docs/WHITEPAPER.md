# QFense whitepaper — superseded

This file contains the earlier Phase 1 whitepaper. Its performance and
capability claims are historical and have been superseded by the validated
release documentation. Do not cite this file for the current system.

Use instead:

- **Technical paper:** [paper/QFENSE-TECHNICAL-PAPER.md](paper/QFENSE-TECHNICAL-PAPER.md)
- **Release notes:** [RELEASE-NOTES-v1.0.0-rc1.md](RELEASE-NOTES-v1.0.0-rc1.md)
- **Capability and compatibility matrix:** [COMPATIBILITY.md](COMPATIBILITY.md)
- **Performance methodology and results:** [PERFORMANCE.md](PERFORMANCE.md)
- **Limitations:** [LIMITATIONS.md](LIMITATIONS.md)
- **Phase 8 evidence:** [evidence/PHASE8.md](evidence/PHASE8.md)

For reference, the historical whitepaper is preserved below unmodified. It
predates the BoringSSL, GnuTLS and Go adapters, the risk engine, the performance
campaigns and the Phase 7 hardening. In particular, its statement that only
OpenSSL 3 is supported and its preliminary single-run RSA timing are no longer
current.

---

# QFense: Runtime Cryptographic Observability for Cloud-Native Infrastructure

**Author:** Abdullah Nadeem
**Project:** QFense eBPF Agent
**Status:** Open-source research prototype

## 1. Executive Summary
As organizations prepare for Post-Quantum Cryptography (PQC) migration, they face a critical blind spot: they do not know where their legacy cryptography is actively running. Static scanners cannot observe ephemeral keys, dynamic memory, or containerized microservices. QFense is a Kubernetes-native eBPF agent that observes OpenSSL execution in live memory and exports a CycloneDX 1.7 schema-valid runtime CBOM. Generic algorithm observations are not upgraded to a concrete scheme that was not observed.

## 2. The Threat Model: Harvest Now, Decrypt Later (HNDL)
Adversaries are currently recording encrypted network traffic with the expectation that future quantum computers will decrypt it. To mitigate this, organizations must identify and migrate all instances of quantum-vulnerable algorithms (RSA, ECC) to Post-Quantum standards (ML-KEM, ML-DSA).

## 3. Architecture & Technical Implementation
QFense leverages **eBPF (Extended Berkeley Packet Filter)** and **CO-RE (Compile Once – Run Everywhere)** to provide deep observability without the overhead of traditional agents.

*   **Kernel-Space Interception:** The agent uses eBPF Uprobes to hook into `libcrypto.so` (`EVP_PKEY_CTX_new_from_name` and `EVP_PKEY_generate`). It captures context creation, keygen initiation, and keygen success.
*   **Event-Time Container Attribution:** The loader captures `bpf_get_current_cgroup_id()` with each event. The bridge maps that event-time ID to a cgroup and then to a container, so attribution survives after a short-lived process exits. If the cgroup is gone, the event is reported as `UNRESOLVED` and the bridge does not fall back to a possibly reused PID. Container-local library instrumentation is still limited to libraries with the observed file identity.
*   **Semantic Accuracy:** The engine distinguishes between an algorithm context request and a completed key generation, eliminating alert fatigue.
*   **Control Plane & Dashboard:** A Flask-based log bridge ingests kernel events, applies an Evidence-Aware Risk Engine, and streams them to a real-time Tailwind CSS dashboard. Phase 1 adds strict versioned schema validation, idempotent `event_id` persistence, bounded per-client SSE queues, retrying delivery with a durable outbox, and kubectl log-stream reconnection.
*   **CBOM Export:** Exports a CycloneDX 1.7 CBOM validated against the vendored official 1.7 JSON schema. The exporter does not infer a concrete algorithm family or scheme from a generic observation such as `RSA`.

## 4. Benchmarking & Performance (Preliminary)
An early measurement compared one baseline run against one active run while generating 100 RSA-2048 keys.

*   **Baseline (no agent):** `25.912s` (single run)
*   **Active (with eBPF agent):** `25.047s` (single run)
*   **Status:** preliminary and not validated. A five-run median and a `< 1%` overhead claim appeared in an earlier draft, but the retained evidence contains one run per configuration. No statistical overhead claim is made here. Phase 6 will run at least 10 paired trials with raw CSV results.

## 5. Current Limitations & Future Work
*   **Container Library Isolation:** The agent currently instruments the host's `libcrypto.so.3`. A container with its own copy of the library has a different file identity, so its OpenSSL operations are not observed. A Phase 0 negative control confirmed this: a container-local copy with the same SHA-256 produced zero events while a host control produced three.
*   **Container Attribution:** The bridge resolves the event-time `cgroup_id` first and falls back to `/proc/<pid>/cgroup` only for legacy events without one. If an event-time cgroup is gone, the row keeps the observed `cgroup_id` but reports `UNRESOLVED`; no container ID is fabricated.
*   **Library Support:** Only OpenSSL 3 is currently supported; GnuTLS, BoringSSL and Go `crypto/tls` are not implemented.
*   **Live DaemonSet Image:** The Phase 1 loader is running in the live DaemonSet with Downward API provenance (`source`, `node`, `agent_instance`). A real container workload was observed and attributed to its container after the generating process exited; the evidence is in `docs/evidence/phase1/live-k8s/`. The DaemonSet was not rebuilt or restarted during the Phase 1 closure run.

## 6. Conclusion
QFense demonstrates that runtime cryptographic observability is achievable with eBPF uprobes on a supported OpenSSL 3 host library. It provides per-event provenance, event-time container attribution, and preserves the distinction between context creation and key generation, and it exports a CycloneDX 1.7 schema-valid CBOM without inventing unobserved schemes. The current prototype still lacks arbitrary container-local library coverage and TLS cipher-suite visibility, and its performance claims remain preliminary.
