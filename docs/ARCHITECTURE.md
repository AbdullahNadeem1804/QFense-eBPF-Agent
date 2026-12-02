# QFense architecture

Status: describes the `v1.0.0-rc1` implementation validated in Phase 8. The
diagram and component boundaries are the working architecture established in
Phases 0–7; Phase 8 adds documentation and release packaging, not a redesign.

## 1. Design goals

1. Observe cryptographic key-generation operations that actually execute, not
   only libraries present on disk.
2. Preserve provenance and event-time identity so an observation can be
   attributed after a short-lived process or container has exited.
3. Never invent a scheme, key size, outcome or container identity that the
   evidence does not support.
4. Keep the sensor, delivery path, control plane and analysis tools separable
   so each can be tested and replaced independently.
5. Make every claim reproducible from committed code, tests and raw data.

## 2. Component view

```mermaid
flowchart TB
  subgraph Host["Linux node"]
    subgraph K8s["Kubernetes workloads"]
      W1["container A<br/>OpenSSL 3"]
      W2["container B<br/>BoringSSL"]
      W3["container C<br/>GnuTLS"]
    end
    HP["host processes<br/>OpenSSL 3"]
    GT["Go executables"]

    subgraph Kernel["kernel"]
      UP["uprobes / uretprobes"]
      MAPS["BPF maps<br/>context + algorithm state"]
      RING["1 MiB BPF ring buffer"]
    end

    subgraph Sensor["qfense-agent DaemonSet"]
      DISC["discovery<br/>/proc/&lt;pid&gt;/maps, map_files, exe"]
      ADP["adapters<br/>openssl, boringssl, gnutls, go"]
      ENC["event encoder<br/>schema v1.2 JSON"]
    end

    subgraph Control["control plane (host or sidecar)"]
      BR["bridge.py<br/>schema validation<br/>cgroup → container<br/>retry + spool + checkpoint"]
      API["web_dashboard.py<br/>Flask API, SQLite, SSE"]
      RISK["risk_engine<br/>normalize → classify → rules → confidence"]
      CBOM["cbom.py<br/>CycloneDX 1.7"]
      CORR["correlation.py<br/>static/runtime drift"]
    end

    DB[("SQLite<br/>events + assessments")]
    SPOOL[("~/.qfense/bridge-spool<br/>0700/0600")]
    UI["browser dashboard"]
  end

  W1 --> UP
  W2 --> UP
  W3 --> UP
  HP --> UP
  GT --> UP
  DISC --> ADP
  ADP --> UP
  UP --> MAPS
  UP --> RING
  RING --> ENC
  ENC -->|"stdout JSON lines"| BR
  BR -->|"POST /api/v1/ingest"| API
  API --> RISK
  RISK --> API
  API --> DB
  API -->|"SSE /stream"| UI
  API --> CBOM
  DB --> CORR
  BR -.->|"undeliverable"| SPOOL
  SPOOL -.->|"replay"| BR
```

## 3. Components

### 3.1 CO-RE agent (`core-agent/`)

- `loader.c` discovers processes, libraries and Go executables, owns the
  adapter registry, resolves symbols to file offsets, and writes JSON.
- `probe.bpf.c` contains the uprobe/uretprobe programs and the BPF maps used to
  carry algorithm/context state between entry and return.
- `adapters/` contains one module per supported library. Each adapter declares
  its identity symbols and lifecycle behaviour; a missing symbol rejects that
  object instead of guessing an offset.
- Discovery reads `/proc/<pid>/maps` and verifies the object's `(st_dev,
  st_ino)` through `/proc/<pid>/map_files`. Container-local libraries are
  attached once per unique inode; one attachment covers every process mapping
  that inode.
- The Go adapter reads `/proc/<pid>/exe` because a static Go binary never maps
  `libcrypto.so`.
- The agent has no network listener. It writes one JSON object per line to
  stdout, which Kubernetes exposes through the container log.

### 3.2 Bridge (`bridge.py`)

- Consumes the agent log stream from Kubernetes (`kubectl logs`) or a local
  JSONL file.
- Validates each event against the exact versioned schema before forwarding.
- Enriches with the container ID resolved from the event-time `cgroup_id`.
  Legacy events without a `cgroup_id` fall back to `/proc/<pid>/cgroup`.
- Retries retryable failures with exponential backoff, keeps a bounded durable
  spool, flushes it on startup and periodically while streaming, and maintains
  per-pod/container log checkpoints so a stream restart does not silently skip
  lines. Duplicate delivery is safe because ingestion deduplicates on
  `event_id`.
- Sends `Authorization: Bearer <token>` only when an ingest token is configured.

### 3.3 Control plane (`web_dashboard.py`)

- Flask application with a SQLite store. The dashboard is authenticated with a
  password session; ingest and assessment use a bearer token.
- Normalizes the observation, applies the versioned risk engine and stores both
  the raw observation and the full assessment.
- Streams new events to authenticated browsers over Server-Sent Events, with a
  bounded subscriber count and bounded per-client queues.
- Exports a CycloneDX 1.7 CBOM validated against the vendored official schema.
- Provides `/healthz` and `/readyz`, a pre-migration backup, and
  `--backup`/`--check`/`--restore` recovery commands.

### 3.4 Analysis tools

- `risk_engine/` is a pure-Python, Flask-independent package. It takes raw
  events or an explicit sequence and returns a reproducible assessment.
- `correlation.py` reads a static CycloneDX CBOM and runtime events (JSON,
  JSONL or the SQLite database) and emits JSON, Markdown and CycloneDX
  correlation reports.
- `cbom.py` builds and validates the runtime CBOM document.

## 4. Event path

1. A workload calls a supported crypto API.
2. The uprobe records the event-time PID, `cgroup_id`, process name, algorithm
   string, symbol and library identity into the ring buffer.
3. Userspace reads the record, resolves any pending context state, and writes
   schema v1.2 JSON to stdout.
4. Kubernetes stores the line in the container log.
5. The bridge follows the log, validates the JSON, resolves the container from
   the event-time cgroup, and POSTs it to `/api/v1/ingest`.
6. The control plane validates again, computes the assessment, stores the row,
   and publishes it to SSE subscribers.
7. The CBOM endpoint aggregates successful key-generation observations.
8. `correlation.py` can compare the stored observations with a static CBOM.

Steps 5–6 are idempotent with respect to `event_id`.

## 5. Deployment topology

Validated topology: one Linux node, one Kubernetes cluster (K3s), one agent
DaemonSet, one bridge, one dashboard, one SQLite database.

| Component | Validated placement |
|---|---|
| agent | Kubernetes DaemonSet in `kube-system`, `hostPID: true` |
| bridge | host process with a kubeconfig (validated) or in-cluster with the provided read-only Role |
| dashboard | host process bound to `127.0.0.1` |
| SQLite | host filesystem, 0600 |
| browser | same host or an SSH tunnel / TLS reverse proxy |

Multi-node aggregation, HA, horizontal dashboard scaling and a production WSGI
server are not implemented.

## 6. Trust boundaries

| Boundary | Assumption | Control |
|---|---|---|
| workload → kernel | workload code is untrusted | uprobes observe arguments only; no workload data is written into the kernel |
| kernel → agent | kernel is trusted | BPF verifier + libbpf; agent needs `BPF`, `PERFMON`, `SYS_ADMIN`, `SYS_PTRACE`, DAC capabilities |
| agent stdout → bridge | log content is untrusted input | strict schema validation; no shell execution of event data |
| bridge → dashboard | network may be hostile | bearer token; loopback default; constant-time comparison |
| browser → dashboard | cookie may be stolen | HttpOnly/SameSite/Secure options; bounded session; CSRF token |
| dashboard → SQLite | local filesystem | 0600 database, `trusted_schema=OFF`, parameterized queries |
| static CBOM → correlation | scanner output may be incomplete | identity-based matching, `UNRESOLVED` instead of guessing |
| Kubernetes API → bridge | credentials may be over-broad | dedicated Role limited to `pods` and `pods/log` reads |

The full threat model and residual risks are in [SECURITY.md](SECURITY.md).

## 7. Failure behaviour

| Failure | Behaviour |
|---|---|
| dashboard unreachable | bridge retries, then spools; replay is lossless and deduplicated |
| kubectl stream exits | bridge reconnects within a bounded budget and resumes from a checkpoint |
| cgroup already removed | event keeps the observed `cgroup_id`; container is `UNRESOLVED` |
| unsupported library | adapter reports unsupported and attaches nothing; no guessed offset |
| malformed event | rejected with a schema error; never stored partially |
| ring buffer full | under normal short bursts no drops were observed; drops are counted by the loader but remain a residual risk |
| database unavailable | ingest returns 503; readiness fails; no silent data loss |
| SIGTERM | dashboard closes SSE subscribers; loader drains, reports stats and detaches |
