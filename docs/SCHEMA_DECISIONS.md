# Event Schema Field Decisions (Phase 1)

This document compares the required Phase 1 evidence fields against the strict
v1 contract in `schemas/event-v1.schema.json` and the persistence layer in
`web_dashboard.py`. It records an explicit decision for every field so a future
phase does not silently change the contract or invent data.

Legend:

| Decision | Meaning |
|---|---|
| **A** | Implemented in schema v1 and persisted now. |
| **B** | Represented indirectly or accepted with a documented limitation. No new v1 field is added. |
| **C** | Rejected as a separate v1 field because it would be redundant, unverifiable, or dishonest. |

The v1 schema remains strict: `additionalProperties` is `false`, so adding a
field is a contract change even when the field is optional. Additive contract
changes therefore require a new `schema_version`, not an edit to v1 in place.

| Required field | Decision | How it is represented | Notes |
|---|---|---|---|
| `library` | **B** | Not emitted. The loader attaches uprobes to the configured host `libcrypto.so.3` path. | Container-local library discovery is not implemented in Phase 1. Emitting a constant would not prove which library a process loaded, so no value is invented. |
| Observed symbol | **B** | `event_type` identifies the attachment point: `0` context creation (`EVP_PKEY_CTX_new_from_name`), `1` keygen entry (`EVP_PKEY_generate`), `2` keygen success (return), `3` keygen failure (return). | A literal symbol string is not emitted. Consumers can map `event_type` to the probe site described in `core-agent/probe.bpf.c`. A dedicated field is deferred to a later contract version. |
| `evidence` | **C** | No payload field. Evidence is the raw event line, its persisted row, the schema/migration records and the retained live evidence files. | A producer-supplied `evidence` string is self-asserted and cannot be validated. Hashes and captured logs are stronger evidence. |
| Event status | **B** | `event_type` (`2` success, `3` failure) and `action` (`Keygen Success`, `Keygen Failed`). | A separate `status` field would duplicate the enum and add a second source of truth. |
| `pid` | **A** | `pid` is required and persisted. | The loader currently sets `pid = bpf_get_current_pid_tgid() >> 32`, which is the thread-group ID (the process ID users see). The name is historical. |
| `tgid` | **C** | Not added separately. `pid` already carries the thread-group ID for this loader. | Adding `tgid` with the same value would be redundant. A later thread-level probe can introduce a clearly named pair in a new schema version. |
| `cgroup_id` | **A** | Optional integer in v1; captured with `bpf_get_current_cgroup_id()` and persisted through migration 4 into `events.cgroup_id` and `events_dedup_archive.cgroup_id`. | Legacy rows stay `NULL`. The bridge maps the event-time ID to a cgroup directory and never guesses when the cgroup is gone. |
| `container` | **A** | Optional string added by the bridge; stored as `container_id`; emitted to SSE and the API. | Values are a 12-character container ID, `Host Process`, or `UNRESOLVED`. `UNRESOLVED` is preserved rather than replaced with a guessed identity. |
| Algorithm | **A** | Wire name `algo`, required; database/API name `algorithm`. | The observed string is preserved (for example `RSA` or `X25519`). Schemes are not inferred from generic OpenSSL names. |
| Action | **A** | Required enum: `Context Created`, `Keygen Started`, `Keygen Success`, `Keygen Failed`. | Unknown actions are rejected by strict validation. |
| `operation_id` | **A** | Optional string in v1 and a separate SQLite column. | The loader does not observe an operation identifier, so it is `NULL` instead of being copied from `event_id`. |
| Timestamp | **A** | `timestamp_monotonic_ns` (`bpf_ktime_get_ns()`) plus server-side `observed_at`. | Kernel monotonic nanoseconds are never rendered as UTC or treated as an epoch. |
| Clock domain | **A** | `clock_domain` is the constant `monotonic`. | A producer cannot label monotonic data as wall-clock time. |
| Source | **A** | Required `source`; Kubernetes uses `kubernetes-core-agent`, host runs use the operator-supplied value. | Persisted and returned by the API. |
| Node | **A** | Required `node`, from the Downward API `spec.nodeName` in Kubernetes. | Persisted and returned by the API. |
| Agent instance | **A** | Required `agent_instance`; Kubernetes uses the pod UID. | Persisted and returned by the API. Reconnects and pod restarts are distinguishable. |

## Validation and persistence rules

- `qfense_schema.py` enforces the same v1 contract in the bridge and the API.
- Unversioned Phase 0 events are still accepted and stored with
  `schema_version = "0"`; a present field must still have a usable type.
- Migration 4 is additive. It adds `cgroup_id` to `events` and
  `events_dedup_archive`, records version `4` in `schema_migrations`, and leaves
  pre-existing rows `NULL`.
- `event_id` remains the deduplication key. `operation_id` is never substituted
  for `event_id`.
- The duplicate archive is populated for pre-existing duplicates during
  migration; runtime retries are idempotent and return `duplicate: true`.

## Evidence

- `docs/evidence/PHASE1.md` sections 7, 8, 10 and 11.
- `docs/evidence/phase1/live-k8s/` for the genuine container attribution,
  persistence, deduplication, SSE and spool recovery run.
- `tests/phase1/test_cgroup_persistence.py` for migration, NULL, round-trip,
  duplicate and archive behaviour.
- `tests/phase1/test_bridge_attribution.py` for host, container, exited,
  missing, malformed and unknown cgroup states, plus reconnect and spool tests.
