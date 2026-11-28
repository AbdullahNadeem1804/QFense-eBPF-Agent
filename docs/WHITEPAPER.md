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
*   **Container Attribution (Partial):** A bridge-side resolver maps a host PID to a container ID via `/proc` and cgroups. This lookup happens after the event is read, so short-lived processes are reported as `UNRESOLVED`. Event-time cgroup capture, PID-reuse handling and container-library instrumentation are not yet validated.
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
*   **Container Attribution:** The bridge resolves `/proc/<pid>/cgroup` after the event is received. A process that exits before that lookup is reported as `UNRESOLVED`; no container ID is fabricated.
*   **Library Support:** Only OpenSSL 3 is currently supported; GnuTLS, BoringSSL and Go `crypto/tls` are not implemented.
*   **Live DaemonSet Image:** The Phase 1 loader image was built and saved as a tar, but importing it into K3s requires the operator's privileged command. The running DaemonSet pod still uses the pre-Phase-1 image; live-cluster validation of the Phase 1 loader is therefore not claimed. The Phase 1 loader was validated in a temporary privileged Kubernetes pod and in a privileged host Docker container.

## 6. Conclusion
QFense demonstrates that runtime cryptographic observability is achievable with eBPF uprobes on a supported OpenSSL 3 host library. It provides per-event provenance and preserves the distinction between context creation and key generation, and it exports a CycloneDX 1.7 schema-valid CBOM without inventing unobserved schemes. The current prototype does not yet provide validated container attribution, container-library coverage, or TLS cipher-suite visibility, and its performance claims remain preliminary.
