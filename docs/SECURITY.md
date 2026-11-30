# Security assumptions and posture

This document describes the security model of `v1.0.0-rc1`. It is a research
prototype: the controls below reduce the validated attack surface, but the
release is not a production-hardened multi-tenant product.

The Phase 7 audit and tests are in [evidence/PHASE7.md](evidence/PHASE7.md);
the Phase 8 validation is in [evidence/PHASE8.md](evidence/PHASE8.md).

## 1. Assets

- runtime cryptographic observations and the evidence derived from them;
- the SQLite database and backups;
- the ingest bearer token, dashboard password hash and Flask signing key;
- host process, library and cgroup metadata exposed through `/proc`;
- the node's eBPF/perf privileges;
- Kubernetes credentials used by the bridge.

## 2. Trust boundaries

| Boundary | Assumption | Control |
|---|---|---|
| workload → kernel | workload code is untrusted | uprobes observe arguments; the verifier restricts programs |
| kernel → agent | kernel is trusted | libbpf/CO-RE; minimal capability set |
| agent stdout → bridge | log lines are untrusted | strict schema validation; no shell evaluation |
| bridge → dashboard | network may be hostile | bearer token; constant-time comparison; loopback default |
| browser → dashboard | cookies may be stolen | HttpOnly/SameSite/Secure; bounded session; CSRF |
| dashboard → SQLite | local filesystem | 0600, parameterized SQL, `trusted_schema=OFF` |
| static CBOM → correlation | scanner output may be wrong | identity-based matching; `UNRESOLVED` instead of guessing |
| Kubernetes API → bridge | credentials may be broad | read-only `pods`/`pods/log` Role |

## 3. Authentication and authorization

- **Ingest/assessment**: bearer token from `QFENSE_INGEST_TOKEN` or a 0600
  token file. A remote client without a token is rejected even if the dashboard
  has no password. If no token is configured, only loopback clients may ingest.
- **Dashboard**: password session. A non-loopback bind is refused unless both
  the dashboard password hash and the ingest token are configured (or
  `--allow-insecure-remote` is explicitly used in an isolated lab).
- **Separation**: an ingest token cannot read events, open SSE or use the
  dashboard; a dashboard session does not bypass a configured ingest token.
- **Sessions**: `HttpOnly`, `SameSite=Lax`, optional `Secure`, 8-hour default
  lifetime enforced server-side.
- **CSRF**: synchronizer token on login, logout and every cookie-authenticated
  state-changing request.
- **Login rate limit**: five failures per five-minute window by default.

## 4. Secrets and files

| Secret | Location | Mode |
|---|---|---|
| ingest token | `~/.qfense/ingest.token` | 0600 |
| Flask signing key | `~/.qfense/secret.key` | 0600 |
| SQLite database | `QFENSE_DB` | 0600 (plus `-wal`/`-shm`) |
| backups | operator path | 0600 |
| bridge spool | `~/.qfense/bridge-spool` | directory 0700, files 0600 |
| checkpoints | `~/.qfense/bridge-checkpoints` | directory 0700, files 0600 |

Secret files are read with `O_NOFOLLOW`; symlink targets are refused. Token
comparison uses `hmac.compare_digest`. No credential value is logged.

## 5. Agent privileges

The validated candidate grants exactly:

| Control | Why |
|---|---|
| `hostPID: true` | discover and attach to host and other-container processes |
| `CAP_BPF` | create/load BPF maps and programs |
| `CAP_PERFMON` | create perf events for uprobes |
| `CAP_SYS_ADMIN` | `perf_event_open()` for host uprobes is denied without it on this kernel (`perf_event_paranoid`) |
| `CAP_SYS_PTRACE` | read `/proc/<pid>/map_files` and `/proc/<pid>/exe` |
| `CAP_DAC_OVERRIDE`, `CAP_DAC_READ_SEARCH` | read host libraries and maps not owned by the container user |
| root UID inside the container | a non-root UID with the same capabilities still failed `bpf_object__probe_loading()` and `perf_event_open()` |
| `/sys/kernel/tracing` rw, `/lib/modules` ro, `/usr/src` ro, `/lib` ro | tracefs, CO-RE/BTF, headers, host library attachment |

Removed relative to the original deployment: `privileged: true`, `hostNetwork`,
writable root, default service-account token, and all other capabilities.

Evidence: `--user 65532:65532` with the same capabilities produced
`bpf_object__probe_loading(): Operation not permitted`; removing `SYS_ADMIN`
produced `uprobe perf_event_open() failed: Permission denied`. Read-only root
and `no-new-privileges` worked with the six-capability set.

## 6. Container and Kubernetes controls

- separate candidate DaemonSet, never an automatic replacement of the stable
  workload;
- `automountServiceAccountToken: false` for the agent;
- `allowPrivilegeEscalation: false`;
- dropped capabilities plus the six required additions;
- read-only root filesystem;
- resource requests/limits (50m/128Mi request, 500m/512Mi limit);
- liveness/readiness probes;
- AppArmor and seccomp `Unconfined` **only** because the default profiles block
  `bpf()`/perf events; this is a documented residual risk;
- bridge Role limited to `get/list/watch pods` and `get pods/log` in
  `kube-system`.

## 7. Application controls

- 1 MiB request body limit with an explicit 413;
- strict versioned event schemas; unknown fields and wrong types rejected;
- parameterized SQL; only internal column names are interpolated in the
  duplicate-archive migration;
- `textContent`-only dashboard rendering, no `innerHTML`, no CDN script;
- CSP, `nosniff`, `DENY`, `no-referrer`, COOP/CORP, `Cache-Control: no-store`;
- bounded SSE subscribers and per-client queues; graceful shutdown;
- health/readiness endpoints that expose no secrets;
- `pip-audit` clean on the bounded requirements.

## 8. Residual risks

1. **Root + `CAP_SYS_ADMIN` inside the agent container.** Required for host
   uprobes on this kernel. The blast radius is reduced but not eliminated.
2. **seccomp/AppArmor unconfined.** Default profiles block the required
   syscalls. A production profile should be generated from the exact syscall set.
3. **Static bearer token.** The token is private and compared in constant time,
   but rotation requires restarting the bridge and dashboard. mTLS or workload
   identity is future work.
4. **Flask development server, no built-in TLS.** Bind to loopback or place
   behind TLS and a production WSGI server.
5. **No OS-layer image CVE scan.** `trivy`/`grype` were not available; Python
   dependencies were audited. The base image is `ubuntu:22.04`.
6. **No image signing or SLSA provenance.** Release checksums are provided, but
   the image is not signed.
7. **SQLite is single-node.** Backups are consistent; there is no HA or
   replication.
8. **The dashboard is not containerized.** Hardening is application-level.
9. **Host `namespace`/`pod_name` remain `UNRESOLVED`.** Pre-existing Phase 2
   attribution limitation.
10. **Ring-buffer drops are silent.** Short-burst tests observed zero drops; a
    sustained overload could lose events without an alert.

## 9. Reporting a vulnerability

Do not open a public issue containing an exploit or secret. Contact the
maintainer listed in the repository profile with a minimal reproduction,
affected version, and whether the issue affects the agent, bridge, dashboard or
analysis tools. This is a research release without a formal SLA.
