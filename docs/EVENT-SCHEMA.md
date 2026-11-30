# Event schema and persistence

QFense emits and accepts versioned JSON events. The contract is strict: a
producer that claims a version must supply every required field with the exact
type; unknown fields are rejected. Unversioned pre-Phase-1 events are accepted
only for backward compatibility and are stored as schema version `"0"`.

Schemas live in [`schemas/`](../schemas/):

| File | Version | Introduced |
|---|---|---|
| `event-v1.schema.json` | 1.0 | Phase 1 |
| `event-v1.1.schema.json` | 1.1 | Phase 2 identity |
| `event-v1.2.schema.json` | 1.2 | Phase 4 adapter/probe |
| `assessment-v1.schema.json` | 1.0 | Phase 5 |
| `correlation-v1.schema.json` | 1.0 | Phase 3 |

All three event schemas set `additionalProperties: false`.

## 1. Common fields

| Field | Type | Required | Meaning |
|---|---|---|---|
| `schema_version` | string const | v1.x | `"1.0"`, `"1.1"` or `"1.2"` |
| `event_id` | string | yes | unique identifier for this emission; the three events of one operation have different IDs |
| `event_type` | integer 0–3 | yes | `0` context, `1` started, `2` success, `3` failed |
| `action` | enum | yes | `Context Created`, `Keygen Started`, `Keygen Success`, `Keygen Failed` |
| `pid` | integer | yes | thread-group ID (`bpf_get_current_pid_tgid() >> 32`) |
| `proc` | string | yes | observed process name |
| `algo` | string | yes | observed algorithm string (`RSA`, `EC`, `X25519`, ...) |
| `timestamp_monotonic_ns` | integer | yes | `bpf_ktime_get_ns()`; nanoseconds since boot |
| `clock_domain` | string | yes | `monotonic`; never render this as UTC |
| `source` | string | yes | sensor source, e.g. `kubernetes-core-agent` |
| `node` | string | yes | node name from the Downward API or operator input |
| `agent_instance` | string | yes | pod UID or a boot/PID-derived host identity |
| `operation_id` | string | no | optional correlation identifier; never substituted for `event_id` |
| `cgroup_id` | integer | no | event-time `bpf_get_current_cgroup_id()` |

## 2. v1.1 additions (Phase 2)

Required in v1.1 and v1.2:

| Field | Meaning |
|---|---|
| `tgid`, `tid` | process and thread identity at event time |
| `process_start_time_ns` | process start time used to distinguish PID reuse |
| `process_identity` | canonical `pid:start_time` identity |
| `library_id` | agent-assigned library object ID |
| `library_path` | representative mapped path |
| `library_dev`, `library_ino` | object identity used for attachment |
| `container` | `Host Process`, a 12-character container ID, or `UNRESOLVED` |
| `container_id` | bridge-added full/short identity or `UNRESOLVED` |
| `pod_uid`, `namespace`, `pod_name` | Kubernetes identity or `UNRESOLVED` |

The agent does not invent pod or namespace values. Host events commonly carry
`UNRESOLVED` for those fields; this is a documented Phase 2 limitation, not a
schema error.

## 3. v1.2 additions (Phase 4)

| Field | Values |
|---|---|
| `implementation` | `openssl`, `boringssl`, `gnutls`, `go`, or `UNRESOLVED` |
| `probe` | exact resolved symbol, e.g. `EVP_PKEY_generate`, `gnutls_privkey_generate2`, `crypto/ecdsa.GenerateKey`, or `UNRESOLVED` |

`UNRESOLVED` is used only when an event is drained after its attachment left
the registry. It never means "some library".

## 4. Lifecycle semantics

| Adapter | Context | Started | Success/Failure |
|---|---|---|---|
| OpenSSL 3 | `EVP_PKEY_CTX_new_from_name` | `EVP_PKEY_generate` entry | `EVP_PKEY_generate` return |
| BoringSSL | `EVP_PKEY_CTX_new_id` | `EVP_PKEY_keygen` entry | `EVP_PKEY_keygen` return |
| GnuTLS | `gnutls_privkey_generate2` entry | same entry | return |
| Go | not emitted | entry only | not emitted |

For GnuTLS, context and started are emitted together because the API performs
both in one call. Go goroutine stacks can move, so a uretprobe can return to a
stale stack; the adapter therefore never claims a Go outcome.

## 5. Validation

`qfense_schema.validate_event()`:

1. rejects non-objects;
2. treats a missing/`null`/`"0"` version as legacy and applies a loose check;
3. rejects an unsupported version string;
4. validates the exact versioned schema with Draft 7;
5. returns the effective version.

The bridge and the control plane both call this function. Rejection returns the
machine-readable error list shown in [API.md](API.md); an invalid event is never
partially stored.

## 6. SQLite persistence

The `events` table stores the flat observation plus:

- raw provenance fields (verbatim);
- `assessment` as JSON text;
- `assessment_version`;
- `schema_version`.

Additive migrations (applied in order, each recorded in `schema_migrations`):

| Version | Description |
|---|---|
| 1 | Phase 0 provenance columns |
| 2 | Phase 1 schema metadata columns |
| 3 | `event_id` uniqueness with duplicate archive |
| 4 | event-time `cgroup_id` persistence |
| 5 | Phase 2 process/library/workload identity |
| 6 | Phase 5 explainable assessment |
| 7 | Phase 4 adapter/probe provenance |

`init_db()` writes a timestamped pre-migration backup before applying pending
migrations and refuses to migrate if the backup fails. Existing rows keep
`NULL` for new columns; no value is fabricated.

### Deduplication

A partial unique index on `event_id` makes ingestion idempotent. A duplicate
return is `{"status":"success","duplicate":true}`. Pre-existing duplicate rows
are moved to `events_dedup_archive`, not deleted. `operation_id` is a separate
column and is never used as the dedup key.

## 7. Timestamps and identity

- `timestamp_monotonic_ns` is monotonic boot time. Correlation windows use the
  same domain; do not mix it with kubelet wall-clock timestamps.
- The bridge measures observation latency as log timestamp minus an estimated
  boot wall-clock; this is a measurement convenience, not an event field.
- `process_identity` combines PID and start time so a reused PID is not mistaken
  for the original process.
- `library_dev`/`library_ino` are the attachment identity; `library_path` is a
  representative path, not a unique key.

## 8. Legacy compatibility

The still-deployed Phase 1 agent emits unversioned JSON. Those events are
accepted, checked loosely and stored with `schema_version = "0"`. They lack the
v1.1/v1.2 identity fields, so attribution may be `UNRESOLVED` and the risk
engine treats them as incomplete evidence. New producers must not emit
unversioned events.
