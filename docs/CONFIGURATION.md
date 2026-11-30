# Configuration reference

All settings are environment variables or command-line flags; there is no
configuration file. Defaults are secure for a local evaluation: loopback bind,
private files and fail-closed remote authentication.

## 1. Dashboard (`web_dashboard.py`)

### Authentication and sessions

| Variable | Default | Meaning |
|---|---|---|
| `QFENSE_DASHBOARD_PASSWORD_HASH` | unset | Werkzeug password hash. Required for login and for a non-loopback bind. |
| `QFENSE_DASHBOARD_PASSWORD` | unset | Plaintext alternative for development only. Prefer the hash. |
| `QFENSE_INGEST_TOKEN` | unset | Bearer token accepted by `/api/v1/ingest` and `/api/v1/assess`. |
| `QFENSE_INGEST_TOKEN_FILE` | `~/.qfense/ingest.token` | Private 0600 token file used when `QFENSE_INGEST_TOKEN` is absent. |
| `QFENSE_SECRET_KEY` | unset | Flask signing key. Prefer the 0600 file. |
| `QFENSE_SECRET_KEY_FILE` | `~/.qfense/secret.key` | Persistent signing key file, created 0600 if missing. |
| `QFENSE_DISABLE_SECRET_FILE` | `0` | If true, do not persist a generated signing key. |
| `QFENSE_SESSION_HOURS` | `8` | Server-enforced session lifetime. |
| `QFENSE_COOKIE_SECURE` | `0` | Set to `1` behind TLS to mark cookies `Secure`. |
| `QFENSE_TRUST_PROXY` | `0` | Trust `X-Forwarded-For` for client identity. Only enable behind a trusted proxy. |
| `QFENSE_LOGIN_MAX_ATTEMPTS` | `5` | Failed logins allowed per window per client. |
| `QFENSE_LOGIN_WINDOW_SECONDS` | `300` | Login rate-limit window. |

### Network and storage

| Variable | Default | Meaning |
|---|---|---|
| `QFENSE_HOST` | `127.0.0.1` | Bind address. A non-loopback bind requires both dashboard and ingest credentials unless `QFENSE_ALLOW_INSECURE_REMOTE` is set. |
| `QFENSE_PORT` | `5000` | Bind port. |
| `QFENSE_DB` | `qfense.db` | SQLite database path. Created 0600. |
| `QFENSE_BACKUP` | timestamped `qfense-backup-*.db` | Default destination for `--backup`. |
| `QFENSE_MAX_CONTENT_LENGTH` | `1048576` | Maximum request body in bytes. |

### Streaming and limits

| Variable | Default | Meaning |
|---|---|---|
| `QFENSE_SSE_MAX_CLIENTS` | `32` | Maximum concurrent SSE subscribers. Extra clients receive 503. |
| `QFENSE_SSE_QUEUE_SIZE` | `100` | Per-client queue bound; slow clients are disconnected. |
| `QFENSE_SSE_HEARTBEAT` | `15` | Seconds between SSE keep-alive comments. |
| `QFENSE_LOG_LEVEL` | `INFO` | Python log level. |

### CLI

```text
--host HOST                  bind address (default 127.0.0.1)
--port PORT                  bind port (default 5000)
--backup [PATH]              consistent online SQLite backup
--check                      PRAGMA integrity_check
--restore BACKUP             verify and restore a backup
--hash-password              prompt and print a password hash
--init-token                 create a 0600 ingest token
--allow-insecure-remote      permit an unauthenticated non-loopback bind (isolated lab only)
```

### Security notes

- `--init-token` creates `~/.qfense/ingest.token` with mode 0600 and prints only
  the path.
- The database, WAL/SHM files, backups, spool and checkpoints are private
  (0600/0700).
- The dashboard never logs token or password values.
- Binding to `0.0.0.0` without credentials is refused. Use TLS and a production
  WSGI server for shared access.

## 2. Bridge (`bridge.py`)

| Variable | Default | Meaning |
|---|---|---|
| `QFENSE_INGEST_TOKEN` | unset | Bearer token. Prefer the token file. |
| `QFENSE_INGEST_TOKEN_FILE` | `~/.qfense/ingest.token` | Private token file. |
| `QFENSE_SPOOL_DIR` | `~/.qfense/bridge-spool` | Durable outbox, 0700; files 0600. |
| `QFENSE_SPOOL_FLUSH_INTERVAL` | `30` | Seconds between background spool flushes; `0` disables. |
| `QFENSE_CHECKPOINT_DIR` | `~/.qfense/bridge-checkpoints` | Per-pod/container log checkpoints. |
| `QFENSE_RECOVERY_OVERLAP` | `10` | Seconds of log replay overlap before the checkpoint. Duplicates are removed by `event_id`. |
| `QFENSE_POD_DISCOVERY_INTERVAL` | `10` | Seconds between pod discovery scans. |
| `QFENSE_RECOVERY_TIMEOUT` | `30` | Seconds allowed for recovery before giving up. |
| `QFENSE_CGROUP_ROOT` | `/sys/fs/cgroup` | cgroup filesystem root. |
| `QFENSE_CGROUP_MAX_DEPTH` | `12` | Maximum path depth when resolving a container ID. |
| `QFENSE_CGROUP_CACHE_SECONDS` | `5` | cgroup resolution cache lifetime. |

Common CLI flags:

```text
--kubeconfig PATH            kubeconfig for kubectl
--namespace NAME             default kube-system
--selector LABEL             default app=qfense-agent
--dashboard-url URL          default http://127.0.0.1:5000/api/v1/ingest
--ingest-token TOKEN         bearer token (prefer file)
--ingest-token-file PATH     private token file
--source NAME                provenance source label
--log-file PATH              replay JSONL instead of kubectl logs
--spool-dir PATH             durable outbox
--spool-max-events N         default 10000
--no-spool                   disable the outbox
--max-retries N              default 2
--retry-backoff SECONDS      default 0.5
--retry-backoff-max SECONDS  default 10
--reconnect-attempts N       default 3
--legacy-label-stream        old single-stream mode (debug only)
```

Do not pass a secret on the command line where `ps` can expose it. Use
`QFENSE_INGEST_TOKEN_FILE`.

## 3. Agent (`core-agent/loader`)

| Flag | Default | Meaning |
|---|---|---|
| `--scan-interval-ms N` | implementation default | Process/library discovery interval. |
| `--grace-seconds N` | implementation default | Grace period before detaching on shutdown. |
| `--libname NAME` | unset | Restrict host library discovery to one name. |
| `--host-lib PATH` | unset | Attach an explicit host library path. |
| `--max-libraries N` | implementation default | Cap on attached library objects. |
| `--exclude-dev-ino DEV:INO` | unset | Exclude a device/inode, e.g. a host copy duplicated in a container. |
| `--no-container-local` | off | Disable container-local discovery. |
| `--disable-adapter NAME` | unset | Disable one adapter (`openssl`, `boringssl`, `gnutls`, `go`). |
| `--list-adapters` | — | Print adapter names and exit. |
| `--classify PATH` | — | Identify an ELF object without attaching. |
| `--scan-once` | off | Run one discovery pass and exit. |

The agent reads `QFENSE_SOURCE`, `QFENSE_NODE_NAME` and
`QFENSE_AGENT_INSTANCE` for provenance; in Kubernetes these come from the
Downward API.

## 4. Risk engine and correlation

The risk engine has no runtime environment configuration; rules and versions
are code pinned in `risk_engine/versions.py`. The active catalogue is available
at `GET /api/v1/risk/rules`.

Correlation is configured entirely by CLI:

```text
--static PATH                required static CycloneDX CBOM
--runtime PATH               JSON, JSONL or QFense SQLite
--actions LIST               default "Keygen Success" (or "all")
--window-start-ns N          optional monotonic lower bound
--window-end-ns N            optional monotonic upper bound
--ground-truth PATH          optional expected pairs/labels
--json PATH                  JSON report
--report PATH                Markdown report
--cyclonedx PATH             CycloneDX correlation output
```

## 5. Precedence

1. Command-line flag.
2. Environment variable.
3. Built-in default.

For secrets, an explicit `QFENSE_INGEST_TOKEN` wins over the token file, and
`QFENSE_SECRET_KEY` wins over the key file.
