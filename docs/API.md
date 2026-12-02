# HTTP API

Base URL in the validated deployment: `http://127.0.0.1:5000`.

The API has two authentication planes:

- **ingest bearer token** for `/api/v1/ingest` and `/api/v1/assess`;
- **dashboard session** for events, rule catalogue, CBOM, SSE and the HTML UI.

When no credential is configured, the corresponding plane is available only to
loopback clients. A non-loopback bind without credentials is refused at
startup. See [CONFIGURATION.md](CONFIGURATION.md).

## 1. Authentication matrix

| Endpoint | Session | Bearer token | Public |
|---|---|---|---|
| `GET /healthz` | no | no | yes |
| `GET /readyz` | no | no | yes |
| `GET /login` | no | no | yes |
| `POST /login` | CSRF token from login page | no | — |
| `POST /logout` | yes + CSRF | no | — |
| `GET /` | yes | no | loopback only when no password is set |
| `GET /api/v1/events` | yes | no | loopback only when no password is set |
| `GET /api/v1/risk/rules` | yes | no | loopback only when no password is set |
| `GET /export-cbom` | yes | no | loopback only when no password is set |
| `GET /stream` | yes | no | loopback only when no password is set |
| `POST /api/v1/ingest` | yes + CSRF, or token | yes | loopback only when no token is set |
| `POST /api/v1/assess` | yes + CSRF, or token | yes | loopback only when no token is set |

A bearer token does **not** grant dashboard access, and a dashboard session does
not bypass token configuration when the token is set. The two capabilities are
deliberately separate.

## 2. Ingest an event

```http
POST /api/v1/ingest
Authorization: Bearer <token>
Content-Type: application/json
```

Body: one schema v1.0, v1.1 or v1.2 event. Example:

```json
{
  "schema_version": "1.2",
  "event_id": "agent-123-0",
  "event_type": 2,
  "action": "Keygen Success",
  "pid": 4242,
  "tgid": 4242,
  "tid": 4242,
  "proc": "openssl",
  "cgroup_id": 99,
  "algo": "RSA",
  "timestamp_monotonic_ns": 123456789,
  "clock_domain": "monotonic",
  "source": "kubernetes-core-agent",
  "node": "qfense",
  "agent_instance": "agent-uid",
  "process_start_time_ns": 123000000,
  "process_identity": "4242:123000000",
  "library_id": 1,
  "library_path": "/lib/x86_64-linux-gnu/libcrypto.so.3",
  "library_dev": 64768,
  "library_ino": 402806,
  "implementation": "openssl",
  "probe": "EVP_PKEY_generate",
  "container": "Host Process",
  "container_id": "UNRESOLVED",
  "pod_uid": "UNRESOLVED",
  "namespace": "UNRESOLVED",
  "pod_name": "UNRESOLVED"
}
```

Success:

```json
{"status":"success","event_id":"agent-123-0","duplicate":false}
```

A repeated `event_id` returns `200` with `"duplicate": true`; the row is not
stored twice. A schema failure returns `400` with:

```json
{"error":"event validation failed","schema_version":"1.2",
 "errors":["/algo: expected type string, got int"],"status":"error"}
```

Notes:

- `cgroup_id` may be absent for legacy events; the bridge resolves those from
  `/proc/<pid>/cgroup`.
- `container`, `container_id`, `pod_uid`, `namespace` and `pod_name` are
  provenance fields. `UNRESOLVED` is a valid, honest value.
- The control plane recomputes the assessment; the caller cannot supply a
  severity or confidence.
- The endpoint never accepts `key_parameters.verified = true` from a network
  caller.

## 3. Assess without persisting

```http
POST /api/v1/assess
Authorization: Bearer <token>
Content-Type: application/json
```

Single event:

```json
{"schema_version":"1.2", "...":"..."}
```

Explicit sequence:

```json
{"events":[{"action":"Keygen Started","algo":"RSA", "...":"..."},
           {"action":"Keygen Success","algo":"RSA", "...":"..."}]}
```

Response:

```json
{"status":"success","assessment":{"assessment_id":"asm-...",
  "severity":"HIGH","confidence":{"label":"medium","score":0.604},
  "ruleset":{"id":"qfense-crypto-risk","version":"1.0.0","hash":"sha256:..."},
  "...":"..."}}
```

Limits: at most 1,000 events; every event must validate. Nothing is written to
the database.

## 4. Read events

```http
GET /api/v1/events?limit=50
Cookie: qfense_session=...
```

`limit` is an integer in `[1, 500]`; a non-integer is `400`. The response is a
JSON array, newest first. Each item is the stored row with the `assessment`
column decoded from JSON text. Provenance and identity fields are returned
verbatim; missing values are `null`, not guesses.

## 5. Risk rule catalogue

```http
GET /api/v1/risk/rules
```

Returns the engine/ruleset versions, the ruleset hash, and every active rule
with its conditions, severity, evidence strength, confidence cap and
recommendation. See [RISK-ENGINE.md](RISK-ENGINE.md).

## 6. CBOM export

```http
GET /export-cbom
```

Returns a CycloneDX 1.7 JSON document with
`Content-Disposition: attachment;filename=qfense_cbom.json`. It aggregates up
to the 50 most recent `Keygen Success` rows. The document is validated against
the vendored official schema before it is returned; a validation failure
returns `500` rather than an invalid BOM. See [CBOM.md](CBOM.md).

## 7. SSE stream

```http
GET /stream
Accept: text/event-stream
Cookie: qfense_session=...
```

Example:

```text
: connected

: keep-alive

data: {"event_id":"agent-123-0","algo":"RSA","risk":"HIGH", ...}
```

- One `data:` line per new event.
- A comment line every `QFENSE_SSE_HEARTBEAT` seconds.
- The subscriber count is capped (`QFENSE_SSE_MAX_CLIENTS`); over the cap the
  endpoint returns `503`.
- Slow clients are disconnected when their bounded queue fills.
- The stream is closed on SIGTERM/SIGINT.

## 8. Health

```http
GET /healthz  -> {"status":"ok","service":"qfense-dashboard"}
GET /readyz   -> {"status":"ready"}   or 503 {"status":"error",...}
```

`/readyz` performs a lightweight SQLite query. It never returns secrets.

## 9. Errors and headers

| Status | Meaning |
|---|---|
| `400` | malformed JSON, invalid schema, bad limit or assessment input |
| `401` | missing/invalid token or session |
| `403` | missing/invalid CSRF token |
| `404` | unknown route |
| `413` | request body over the configured limit |
| `429` | login rate limit |
| `500` | unhandled error or CBOM validation failure |
| `503` | database unavailable, dashboard auth unconfigured, or SSE capacity |

Every response carries `X-Content-Type-Options: nosniff`,
`X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, a restrictive
`Content-Security-Policy`, `Cross-Origin-Opener-Policy: same-origin`,
`Cross-Origin-Resource-Policy: same-origin`, and `Cache-Control: no-store`
(except static assets). `Strict-Transport-Security` is added when the request is
secure or `QFENSE_COOKIE_SECURE=1`.
