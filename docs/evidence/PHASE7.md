# Phase 7 — security hardening, least privilege and deployment defaults

Status: **complete for the Phase 7 scope.** This phase audits the Phase 0–6B
prototype, applies bounded hardening, builds a separate candidate image and
validates a separate test DaemonSet. It does not start Phase 8 and does not
replace, retag or push the stable deployment.

- Branch: `phase7-security-hardening`
- Branch base: `prephase7-audit` at `2eb15bf`
- Candidate image: `qfense-core:phase7-candidate`
- Candidate image ID:
  `sha256:2b78108959c29679ec63ae66c6d18fc36ce99f8c63cc8a3a0d13c34878bd3dac`
- Candidate DaemonSet: `deploy/phase7/daemonset-candidate.yaml`
- Regression suites: `tests/phase0` … `tests/phase7`
- Stable DaemonSet at the end of testing: `qfense-agent`, 1/1 Ready,
  unchanged
- No commit was pushed, no tag changed, and `main` was not touched.

## 1. Scope and non-goals

In scope:

1. eBPF privilege requirements and whether the `privileged: true` container can
   be reduced without breaking instrumentation;
2. host mounts, capabilities and Kubernetes RBAC;
3. ingest authentication, dashboard authentication, authorization separation
   and CSRF;
4. input validation, request-size bounds, SQL injection and XSS;
5. secure Flask configuration, session lifetime, security headers and safe
   local defaults;
6. SQLite migration safety, backup, integrity checking and restore;
7. secrets (ingest token, Flask signing key, password hash) and their file
   permissions;
8. Docker image defaults, dependency bounds, logging and container hardening;
9. SSE lifecycle, subscriber bounds, graceful shutdown and health checks;
10. durable spool/checkpoint permissions and full-spool behaviour;
11. resource limits and deployment probes;
12. a separate candidate DaemonSet, host/container-local/multi-library
    instrumentation validation and rollback.

Non-goals: Phase 8, multi-node clusters, a production TLS terminator, replacing
the stable DaemonSet, and retuning the eBPF probes. The pre-existing
`namespace=UNRESOLVED` / `pod_name=UNRESOLVED` attribution limitation is also
out of scope; it is recorded as a residual risk rather than hidden.

## 2. Environment at validation

| Item | Value |
|---|---|
| Host | `qfense` Linux VM, x86_64 |
| Kernel | `5.15.0-204-generic` |
| OS | Ubuntu 22.04.5 LTS |
| Root filesystem | 27 GB, ~14 GB available before image build |
| Memory | 2.8 GiB total, ~1.3 GiB available |
| Swap | 4 GiB |
| Docker | 29.1.3 |
| K3s | `v1.37.2+k3s1` |
| Python | 3.10.12 system; clean Phase 7 venv used for fixed dependencies |
| System Flask | 2.0.1 / Werkzeug 2.0.2 (pre-existing; not secure enough) |
| Phase 7 venv | Flask 3.1.3 / Werkzeug 3.1.9 / requests 2.34.2 / jsonschema 4.26.0 |

K3s access was available through `KUBECONFIG=/home/abdullah/.kube/config`.
`sudo -n` is not available, so the image was imported into the K3s containerd
store with the privileged import container already used by Phase 6A rather than
with `sudo k3s ctr`.

## 3. Threat model

### 3.1 Assets

- Cryptographic observations (process, container, library, algorithm, risk).
- The SQLite event database and its backups.
- The ingest bearer token, dashboard password hash and Flask signing key.
- Host process/library metadata exposed by `/proc` and host mounts.
- The node's eBPF/perf privileges and the K3s API credentials used by an
  in-cluster bridge.

### 3.2 Actors and trust boundaries

| Actor / boundary | Capability assumed |
|---|---|
| Unauthenticated network client | Can reach the dashboard port if exposed; must not read events, ingest events or open SSE |
| Compromised workload / pod | Can generate events, fill logs, attempt to spoof identity fields |
| Local unprivileged user | Can read published files, not `~/.qfense` secrets or the DB |
| Operator | Can start/stop the dashboard and bridge, deploy the candidate |
| Supply chain | A dependency or base image could contain a known vulnerability |
| Kernel ↔ agent container | The kernel is trusted; the agent needs eBPF/perf access |
| Agent stdout ↔ bridge | JSON lines are validated before persistence |
| Bridge ↔ dashboard | HTTP; now authenticated with a bearer token |
| Browser ↔ dashboard | Cookie session; state changes require a CSRF token |

### 3.3 Principal threats and controls

| Threat | Control |
|---|---|
| Forged/hostile event injection | Bearer token for ingest; remote clients fail closed when no token is configured |
| Event/DB disclosure | Dashboard password session; read endpoints no longer public |
| Login CSRF / session riding | Synchronizer CSRF token on login, logout and every state-changing request |
| Session theft/replay | HttpOnly, SameSite=Lax cookie; optional Secure; bounded lifetime; server-side `auth_at` check |
| Credential disclosure | Secrets are 0600 in `~/.qfense`, never rendered; tokens are never logged |
| Request-body or subscriber exhaustion | 1 MiB body limit, 413 handler, bounded SSE clients and bounded per-client queues |
| SQL injection | All values parameterized; only internal identifiers are interpolated; `trusted_schema=OFF` |
| Stored XSS | Dashboard JavaScript uses `textContent`, not `innerHTML`; CSP forbids inline script |
| Container breakout/blast radius | Separate candidate, read-only root, dropped capabilities, no host network, no API token |
| Over-broad K8s access | Agent SA disabled; bridge Role limited to `pods` and `pods/log` reads |
| Unrecoverable migration | Pre-migration backup; restore CLI verifies integrity first |
| Dependency compromise | Fixed minimum versions with upper bounds; `pip-audit` clean |

## 4. Findings and remediation

Severity is for the prototype deployment, not a production risk rating. “Fixed”
means the code/manifest is changed and tested. “Accepted” means the risk is
understood and bounded for this phase.

| ID | Area | Severity | Finding | Remediation | Status |
|---|---|---|---|---|---|
| P7-01 | Ingest | High | `/api/v1/ingest` and `/api/v1/assess` accepted events from any reachable client and had no credential | Bearer token from `QFENSE_INGEST_TOKEN` or a 0600 token file; remote clients always require it; loopback-only when no token is configured | Fixed |
| P7-02 | Dashboard | High | Dashboard, events, rule catalogue, CBOM and SSE were unauthenticated; server defaulted to `0.0.0.0` | Password session, login page, loopback default, and refusal to bind a non-loopback address without both dashboard and ingest credentials | Fixed |
| P7-03 | CSRF | Medium | No CSRF protection on login/logout or any cookie-authenticated state change | Synchronizer token; login POST now requires it; logout and all mutating methods validate it | Fixed |
| P7-04 | Sessions | Medium | No signing key management, no expiry enforcement, no cookie hardening | Persistent 0600 signing key, HttpOnly/SameSite/Secure options, 8-hour default lifetime, server-side expiry | Fixed |
| P7-05 | Input bounds | Medium | Request body was unbounded and SSE subscribers were unbounded | 1 MiB `MAX_CONTENT_LENGTH`, explicit 413 check, per-client bounded queues and a configurable client cap | Fixed |
| P7-06 | SSE lifecycle | Medium | Subscribers were not explicitly closed on shutdown | `close_all()` on SIGTERM/SIGINT; generator finally-block unsubscribes; live two-client and bound tests | Fixed |
| P7-07 | Spool files | Medium | Spool/checkpoint directories and files inherited the caller umask | Directories 0700, files 0600, atomic writes with `O_EXCL`, symlink refusal for secrets | Fixed |
| P7-08 | Agent container | High | `privileged: true`, writable root, no probes, no resource limits, host network | Candidate uses only six required capabilities, read-only root, no host network, resource requests/limits, liveness/readiness probes, AppArmor/seccomp unconfined only where required | Fixed, residual SYS_ADMIN |
| P7-09 | RBAC | Medium | No dedicated ServiceAccount/Role; default token automount; bridge access implied broad kubeconfig rights | Agent `automountServiceAccountToken: false`; bridge ServiceAccount with Role restricted to `pods`/`pods/log` reads | Fixed |
| P7-10 | Database recovery | Medium | Migrations had no guaranteed pre-change backup or restore path | Online backup before migration, integrity check, `--backup`, `--check`, `--restore` with automatic pre-restore backup | Fixed |
| P7-11 | Dependencies | High | Unbounded requirements and vulnerable system Flask/Werkzeug | Requirements pinned to fixed minimums with upper bounds; `pip-audit` reports no known vulnerabilities | Fixed in requirements; system Python remains old (residual) |
| P7-12 | Health/shutdown | Medium | No health endpoints for the dashboard; no documented shutdown | `/healthz`, `/readyz`; SIGTERM closes SSE and exits; loader already drains the ring buffer and detaches | Fixed |
| P7-13 | Logging | Low | A careless change could log tokens or passwords | No credential values are logged; only auth kind and client address; `--hash-password`/`--init-token` print only the file path or hash | Fixed |
| P7-14 | SQL construction | Low | Bandit flags f-string SQL in the duplicate-archive migration | Interpolated text is limited to internal column names and a fixed predicate; all values remain parameters | Accepted |
| P7-15 | Subprocess use | Low | Bandit flags `subprocess` in the bridge | The bridge executes `kubectl` with an argument vector and no shell; operator controls the binary/args | Accepted |
| P7-16 | WSGI/TLS | Medium | Built-in Flask development server and no built-in TLS | Documented as an isolated-prototype deployment; put it behind a TLS reverse proxy and a production WSGI server | Residual |
| P7-17 | Image scanning | Medium | No `trivy`/`grype`/`gitleaks`/`hadolint` on the host | Python dependencies audited with `pip-audit`; image/secret scans remain a residual supply-chain gap | Residual |
| P7-18 | Attribution | Low | `namespace` and `pod_name` are `UNRESOLVED` for host events | Pre-existing Phase 2 limitation, not altered by hardening | Accepted |

## 5. Permission requirements

The service must load BPF programs and create uprobes on host libraries and
container-local libraries. The candidate grants only the following:

| Control | Why it is required |
|---|---|
| `hostPID: true` | Discover and attach to processes in other containers and on the host |
| `CAP_BPF` | Create and load BPF maps/programs |
| `CAP_PERFMON` | Create perf events for uprobes |
| `CAP_SYS_ADMIN` | `perf_event_open()` for a host uprobe is denied without it on this host (`perf_event_paranoid`); removing it produced `uprobe perf_event_open() failed: Permission denied` |
| `CAP_SYS_PTRACE` | Read `/proc/<pid>/map_files` and `/proc/<pid>/exe` |
| `CAP_DAC_OVERRIDE`, `CAP_DAC_READ_SEARCH` | Read host libraries and process maps whose ownership/mode would otherwise block the agent |
| Root UID in the container | A non-root UID with the same added capabilities still failed to load the BPF skeleton with `Operation not permitted`; root is required inside this namespace |
| `/sys/kernel/tracing` (rw) | Tracefs access for BPF |
| `/lib/modules` (ro) | Kernel/BPF CO-RE support |
| `/usr/src` (ro) | CO-RE headers used by the loader |
| `/lib` (ro) | Host OpenSSL library attachment |

Removed relative to the stable manifest: `privileged: true`, `hostNetwork`,
writable root filesystem, default ServiceAccount token, and every capability
outside the table.

Non-root test evidence: `--user 65532:65532` with the same capabilities and an
unlimited memlock produced `bpf_object__probe_loading(): Operation not
permitted`; therefore the candidate keeps `runAsUser: 0` but drops all other
capabilities and makes the root filesystem read-only.

## 6. Code and configuration changes

### 6.1 New modules and files

| File | Purpose |
|---|---|
| `qfense_security.py` | Environment parsing, constant-time token comparison, private secret files, secure umask, password hashing, sliding-window limiter |
| `templates/login.html` | Password login form with CSRF token |
| `static/qfense.css` | Local stylesheet (removes the Tailwind CDN dependency) |
| `static/dashboard.js` | DOM construction with `textContent`; SSE and initial event load |
| `tests/phase7/` | 36 security/robustness/default tests and runner |
| `deploy/phase7/daemonset-candidate.yaml` | Separate least-privilege candidate |
| `deploy/phase7/rbac-bridge.yaml` | Read-only bridge ServiceAccount/Role/RoleBinding |
| `deploy/phase7/build-candidate.sh` | Reproducible candidate build and adapter check |
| `core-agent/.dockerignore` | Keeps source/object files out of the runtime context |

### 6.2 Changed files

- `web_dashboard.py`: authentication, authorization, CSRF, headers, limits,
  private DB files, migration backup, backup/check/restore CLI, health
  endpoints, bounded SSE, graceful shutdown, security logging.
- `bridge.py`: bearer-token support (env, file or `--ingest-token`), private
  spool/checkpoint permissions, atomic writes.
- `templates/index.html`: local assets, CSRF logout form, no CDN script.
- `core-agent/Dockerfile`: minimal runtime, explicit `ENTRYPOINT`, healthcheck,
  OCI labels.
- `requirements.txt`: fixed minimums, upper bounds.

### 6.3 Secure operator defaults

- Dashboard binds `127.0.0.1` unless `QFENSE_HOST` says otherwise.
- A non-loopback bind is refused unless both `QFENSE_DASHBOARD_PASSWORD_HASH`
  and `QFENSE_INGEST_TOKEN` are set (or `--allow-insecure-remote` is used for an
  isolated lab).
- Without a dashboard password, only loopback clients are served.
- Without an ingest token, only loopback clients may ingest.
- `QFENSE_COOKIE_SECURE=1` and `QFENSE_TRUST_PROXY=1` are the intended settings
  behind TLS.
- Secret files are created under `~/.qfense` with mode 0600 and directories
  0700.

## 7. Test results

### 7.1 Unit and integration regressions

Every suite was run twice: with the system Python (Flask 2.0.1) and with the
clean Phase 7 venv (Flask 3.1.3 / Werkzeug 3.1.9). No assertion was weakened.

| Suite | Tests | Result |
|---|---:|---|
| `tests/phase0` | 26 | OK |
| `tests/phase1` | 95 | OK |
| `tests/phase2` (runs phase0/1 plus phase2) | 26 + 95 + 17 | OK |
| `tests/phase3` | 49 | OK |
| `tests/phase4` | 17 + 49 + 83 + 20 | OK |
| `tests/phase5` | 95 + 17 + 49 + 83 | OK |
| `tests/phase7` | 36 | OK |

The phase2/4/5 runners intentionally re-run earlier suites; the counts above
are the runner outputs, not deduplicated totals.

Phase 6B is a measurement harness rather than a unit suite. Its ingestion path
was re-run against the hardened dashboard with a reduced, non-destructive
configuration:

```
cd benchmarks/phase6b
python3 bench_ingest.py --replay-events 50 --replay-trials 1 \
  --high-events 50 --high-trials 1 --posts 20 --sse-events 10 \
  --sse-burst 10 --recovery-events 20 --recovery-trials 1 \
  --out /tmp/opencode/phase7-phase6b-ingest
```

Output:

```
replay   1 baseline    0.77s rows=50 loss=0
replay   2 agent       0.77s rows=50 loss=0
high     1            0.77s rows=50 loss=0
recover  1 spooled=20 recovered=20 loss=0 time=0.39s
```

The full Phase 6A/6B raw evidence was not overwritten. The candidate image's
instrumentation was instead validated directly (below).

### 7.2 Phase 7 abuse and robustness cases

`tests/phase7` covers, at minimum:

- remote ingest without a token → 401; wrong token → 401; correct token → 200;
- loopback development ingest without a token → 200;
- ingest token cannot read events, open SSE or invoke the dashboard;
- dashboard read endpoints require a password session;
- login CSRF, wrong password, correct password, session expiry and logout CSRF;
- malformed JSON, oversized body, invalid schema, SQL metacharacters in fields;
- SQL injection in `limit` is rejected and the `events` table survives;
- script payloads are returned as JSON and the dashboard uses `textContent`;
- security headers and `Cache-Control: no-store` on the login page;
- `/healthz` and `/readyz` are public and do not expose secrets;
- database-unavailable readiness and ingest return 503;
- backup/restore preserves rows and leaves a pre-restore backup at 0600;
- spool directories 0700, spool files 0600, full spool raises a non-retryable
  error;
- token files are 0600 and symlinks are refused;
- bridge sends `Authorization: Bearer …` only when configured;
- SSE subscriber cap and `close_all()` lifecycle;
- candidate manifest is separate, read-only, capability-limited, bounded and
  probed; bridge RBAC contains only `pods`/`pods/log` reads;
- requirements have upper bounds and no obvious tracked secret patterns.

### 7.3 Live HTTP validation

The hardened dashboard was started with a token, a password hash and
`QFENSE_SSE_MAX_CLIENTS=4`:

```
no token ingest                401
wrong bearer token            401
bridge replay with token       2/2 delivered, exit 0
login page                    200
wrong password                401
correct password              302
dashboard after login         200
read events with session      200 (2 rows)
logout without CSRF           403, session retained
logout with CSRF              302, read afterwards 401
two concurrent SSE clients   both received event e2e-sse7
third subscriber over cap     503 (unit-bound test)
SIGTERM                       "received signal 15, closing SSE subscribers", process gone, port free
```

### 7.4 Instrumentation with the reduced capability set

Docker test (same capability set as the candidate, `--read-only`,
`--security-opt no-new-privileges`, seccomp/AppArmor unconfined):

- Host OpenSSL: 20 EC generations × 3 events = **60 events** from the host
  `libcrypto.so.3`.
- Container-local BoringSSL: 5 rounds × 3 = **15 events**, container attributed.
- Container-local GnuTLS: 5 rounds × 3 = **15 events**; container attribution
  was `UNRESOLVED` in this ad-hoc Docker run (pre-existing attribution
  limitation, events themselves were observed).
- Go: `/metrics-server` Go adapter attached and emitted events.
- Loader stats at shutdown:
  `events_openssl=60 events_boringssl=45 events_gnutls=45 events_go=31
  ringbuf_drops=0`; exit code 0; all adapters detached with
  `reason=agent_shutdown`.

The BoringSSL/GnuTLS event totals in the stats are higher than the short
workload counts because a long-lived holder kept the library mapped; this is
the intended Phase 6B attach technique, not event duplication.

### 7.5 Candidate DaemonSet validation

The candidate was imported into the K3s store and deployed as a **separate**
DaemonSet:

```
docker.io/library/qfense-core:phase7-candidate
daemonset.apps/qfense-agent-phase7-candidate created
pod qfense-agent-phase7-candidate-w2swh   1/1 Running
```

Observed server-side security context:

```json
{"allowPrivilegeEscalation":false,
 "appArmorProfile":{"type":"Unconfined"},
 "capabilities":{"add":["BPF","PERFMON","SYS_ADMIN","SYS_PTRACE",
   "DAC_OVERRIDE","DAC_READ_SEARCH"],"drop":["ALL"]},
 "readOnlyRootFilesystem":true,
 "runAsNonRoot":false,
 "runAsUser":0,
 "seccompProfile":{"type":"Unconfined"}}
```

Runtime results:

- four adapters attached (`openssl`, `boringssl`, `gnutls`, `go`);
- host OpenSSL workload: 10 EC generations produced 30 OpenSSL events in the
  candidate log (plus one concurrent Go event);
- resource use: **20m CPU / 73 MiB** against requests `50m/128Mi` and limits
  `500m/512Mi`;
- restart count 0; readiness probe passed;
- deleting the pod recreated it through the DaemonSet and it reached 1/1;
- rollback with `kubectl delete -f deploy/phase7/daemonset-candidate.yaml`
  removed only the candidate; the stable `qfense-agent` remained 1/1 Ready.

### 7.6 RBAC validation

The bridge Role was applied temporarily and checked with `kubectl auth can-i`
as `system:serviceaccount:kube-system:qfense-bridge`:

```
get pods -n kube-system          yes
get pods/log -n kube-system      yes
create pods -n kube-system       no
delete pods -n kube-system       no
get secrets -n kube-system       no
get pods -n default              no
```

The Role and ServiceAccount were removed after the check.

### 7.7 Scans

- `pip-audit -r requirements.txt` against the fixed bounds:
  **No known vulnerabilities found.**
- `bandit` over the Python sources: 0 High, 2 Medium (both f-string SQL in the
  duplicate-archive migration, limited to internal identifiers), 2 Low
  (`subprocess` import and `kubectl` call without `shell=True`). See P7-14 and
  P7-15.
- `trivy`, `grype`, `gitleaks`, `trufflehog`, `semgrep`, `shellcheck` and
  `hadolint` were not installed. No claim is made that they were run.

## 8. Deployment configuration

### 8.1 Build and import

```bash
cd /home/abdullah/QFense-eBPF-Agent
bash deploy/phase7/build-candidate.sh

# Import into the K3s containerd store without sudo (uses the Phase 6A method).
docker save qfense-core:phase7-candidate | \
  docker run --rm -i --privileged \
    -v /run/k3s/containerd/containerd.sock:/run/k3s/containerd/containerd.sock \
    -v /usr/local/bin/k3s:/k3s:ro ubuntu:22.04 \
    /k3s ctr -a /run/k3s/containerd/containerd.sock -n k8s.io images import -
```

### 8.2 Create credentials

```bash
# 0600 token under ~/.qfense/ingest.token
python3 web_dashboard.py --init-token

# Print a Werkzeug password hash for QFENSE_DASHBOARD_PASSWORD_HASH
python3 web_dashboard.py --hash-password
```

Set at least:

```bash
export QFENSE_INGEST_TOKEN_FILE="$HOME/.qfense/ingest.token"
export QFENSE_DASHBOARD_PASSWORD_HASH='<hash printed above>'
# Behind a TLS reverse proxy:
export QFENSE_COOKIE_SECURE=1
export QFENSE_TRUST_PROXY=1
# Optional bounds:
export QFENSE_MAX_CONTENT_LENGTH=1048576
export QFENSE_SSE_MAX_CLIENTS=32
export QFENSE_SESSION_HOURS=8
```

Run the bridge with the same token (or `--ingest-token`):

```bash
python3 bridge.py --ingest-token-file "$HOME/.qfense/ingest.token"
```

### 8.3 Candidate DaemonSet

```bash
export KUBECONFIG=/home/abdullah/.kube/config
kubectl apply -f deploy/phase7/daemonset-candidate.yaml
kubectl get pods -n kube-system -l app=qfense-agent-phase7-candidate -o wide
kubectl logs -n kube-system -l app=qfense-agent-phase7-candidate --tail=40
```

The candidate intentionally has a different name and labels from the stable
`qfense-agent`; do not change the stable image tag during this test.

### 8.4 Rollback

```bash
export KUBECONFIG=/home/abdullah/.kube/config
kubectl delete -f deploy/phase7/daemonset-candidate.yaml
kubectl get pods -n kube-system -l app=qfense-agent
kubectl get pods -n kube-system -l app=qfense-agent-phase7-candidate   # none
```

The rollback was executed and verified. The stable `qfense-agent` remained
1/1 Ready throughout.

### 8.5 Database backup and recovery

```bash
# Consistent online backup (mode 0600, integrity-checked)
python3 web_dashboard.py --backup /secure/qfense-$(date +%Y%m%dT%H%M%SZ).db

# Integrity check
python3 web_dashboard.py --check

# Restore (stop the dashboard first)
python3 web_dashboard.py --restore /secure/qfense-20261130T210000Z.db
```

`--restore` verifies the backup, writes a timestamped `pre-restore` copy of the
current database, replaces the live file atomically and removes stale
`-wal`/`-shm` files. `init_db()` also writes a pre-migration backup and refuses
to migrate if that backup fails.

### 8.6 Health checks

- Dashboard: `GET /healthz` (process alive) and `GET /readyz` (SQLite readable).
- Agent: Docker `HEALTHCHECK` and DaemonSet liveness/readiness both run
  `/app/loader --list-adapters`.
- Graceful shutdown: dashboard SIGTERM closes SSE subscribers; loader SIGTERM
  drains the ring buffer, dumps stats and detaches adapters (verified exit 0).

## 9. Residual risks and accepted limitations

1. **The agent still runs as root with `CAP_SYS_ADMIN`.** This is required for
   host uprobes on this kernel. The blast radius is reduced by a read-only root,
   no host network, dropped capabilities, no API token and a dedicated
   namespace/node. It is not equivalent to an unprivileged container.
2. **seccomp and AppArmor are unconfined for the agent.** The default profiles
   block `bpf()`/perf events. A future production profile should be generated
   from the exact syscall set; this was not attempted without breaking the
   validated instrumentation.
3. **The dashboard uses Flask's development server and has no built-in TLS.**
   Bind it to loopback or place it behind a TLS reverse proxy and a production
   WSGI server. The application-level session/CSRF/header controls are in place,
   but the server itself is not a hardened production terminator.
4. **The ingest token is a static bearer secret.** It is 0600 and constant-time
   compared, but rotation requires restarting the bridge and dashboard. mTLS or
   short-lived workload identity is future work.
5. **SQLite is a single-node store.** Backups are consistent, but there is no
   HA or replication.
6. **No container image CVE scan was run.** `trivy`/`grype` are absent. The base
   image is `ubuntu:22.04` and Python dependencies are audited; the OS package
   layer is not.
7. **The dashboard is not containerized in this phase.** The hardening is
   application-level; a future deployment can add a non-root dashboard image.
8. **The bridge's host kubeconfig may be broader than the in-cluster Role.**
   Prefer the provided `qfense-bridge` ServiceAccount/Role when running the
   bridge inside the cluster.
9. **`namespace`/`pod_name` remain `UNRESOLVED` for host events.** This is a
   pre-existing attribution limitation, not a Phase 7 regression.
10. **Duplicate probes occurred while both the stable and candidate DaemonSets
    ran.** The candidate was removed after validation; the stable workload was
    never replaced.

## 10. Final hardening status

| Requirement | Status |
|---|---|
| Secure local development defaults | Done: loopback bind, private files, refusal of unauthenticated remote bind |
| Dashboard and ingest authentication | Done and live-tested |
| Secure sessions and CSRF | Done and unit/live-tested |
| Authorization separation | Done: token for ingest, session for dashboard, rule/CBOM/SSE gated |
| Safe secret handling | Done: 0600 files, env/file loading, symlink refusal, no logging |
| Least privilege where feasible | Done for capabilities/mounts/rootfs; root + SYS_ADMIN retained by necessity and documented |
| Secure container defaults | Done: read-only root, no host network, dropped caps, healthcheck, separate candidate |
| Bounded resources | Done: K8s requests/limits, body limit, SSE client/queue bounds, spool bound |
| DB backup/recovery | Done: pre-migration backup, `--backup`, `--check`, `--restore` |
| Safe startup/shutdown | Done: health endpoints, SIGTERM handling, SSE close, loader drain/detach |
| Real instrumentation after privilege reduction | Done: host, container-local BoringSSL/GnuTLS, Go, multi-library |
| Candidate build/deploy | Done: `qfense-core:phase7-candidate`, separate DaemonSet, then rolled back |
| Rollback | Done and verified; stable DaemonSet untouched |
| Required abuse/robustness tests | Done: see §7.2 |
| Phase 0–6B regressions | Phase 0–5 suites all OK; Phase 6B ingest path re-run with zero loss; full 6B raw evidence preserved |
| Evidence document | This file |

Phase 7 stops here. Phase 8 has not been started.
