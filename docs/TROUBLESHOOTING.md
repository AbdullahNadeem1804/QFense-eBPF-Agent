# Troubleshooting

Diagnose from the outside in: kernel/BTF → agent attachment → log output →
bridge → dashboard → database → browser.

## 1. Build

| Symptom | Cause | Fix |
|---|---|---|
| `bpftool: command not found` | missing tool | `sudo apt-get install -y bpftool` |
| `vmlinux.h: No such file` | `bpftool btf dump` failed | check `/sys/kernel/btf/vmlinux`; the kernel needs `CONFIG_DEBUG_INFO_BTF` |
| `fatal error: bpf/libbpf.h` | headers missing | `sudo apt-get install -y libbpf-dev` |
| `cannot find -lbpf` | libbpf not installed | install `libbpf-dev` and `libbpf0` |
| `probe.skel.h` missing | `probe.bpf.c` compile failed | run `make -C core-agent` and read the clang error |
| loader builds but `--list-adapters` fails | shared library missing | `ldd core-agent/loader` |

## 2. Agent attachment

| Log / error | Meaning | Fix |
|---|---|---|
| `bpf_object__probe_loading(): Operation not permitted` | insufficient privilege or non-root UID | run as root with `BPF`/`PERFMON`; see [SECURITY.md](SECURITY.md) |
| `uprobe perf_event_open() failed: Permission denied` | missing `CAP_SYS_ADMIN` or `perf_event_paranoid` restriction | add `SYS_ADMIN` or lower the paranoid setting on a controlled host |
| `[unsupported] openssl: missing symbols` | object is not OpenSSL 3 provider API (for example 1.1.1) | use a supported object; do not guess offsets |
| `[unsupported] go: relevant binary has no key-generation symbols` | stripped or unrelated Go binary | expected for stripped binaries; use an unstripped build |
| no events for a container-local library | library mapped after the last scan, or discovery disabled | wait one scan interval, check `--scan-interval-ms`, do not use `--no-container-local` |
| no events for host OpenSSL | wrong `--host-lib` or no mapped library | `./loader --classify /lib/x86_64-linux-gnu/libcrypto.so.3` |
| `ringbuf_drops` > 0 | sustained burst exceeded the buffer | reduce burst/scan rate; drops are a residual risk |

Quick checks:

```bash
./core-agent/loader --list-adapters
./core-agent/loader --classify /lib/x86_64-linux-gnu/libcrypto.so.3
./core-agent/loader --scan-once
```

## 3. Kubernetes

| Symptom | Cause | Fix |
|---|---|---|
| pod `ImagePullBackOff` / `ErrImageNeverPull` | image not in the node store | import it; the manifests use `imagePullPolicy: Never` |
| pod `CrashLoopBackOff` | capability, BTF or host mount problem | `kubectl logs`, then `kubectl describe pod` |
| `permission denied` reading `/etc/rancher/k3s/k3s.yaml` | kubeconfig not readable by the user | `export KUBECONFIG="$HOME/.kube/config"` or use `sudo k3s kubectl` |
| candidate and stable both attach | expected during acceptance testing | remove the candidate after validation |
| no bridge events | wrong selector or namespace | `--selector app=qfense-agent-phase8-candidate`, `--namespace kube-system` |
| `kubectl logs` exits 0 | followed pod replaced | the bridge reconnects within its budget; inspect checkpoint/spool |

Inspect the effective security context:

```bash
kubectl get pod -n kube-system -l app=qfense-agent-phase8-candidate \
  -o jsonpath='{.items[0].spec.containers[0].securityContext}'; echo
```

## 4. Bridge

| Symptom | Cause | Fix |
|---|---|---|
| `401 ingest authentication required` | token missing or wrong | set `QFENSE_INGEST_TOKEN_FILE`; verify the file is 0600 and readable |
| events spool but never deliver | dashboard down or wrong URL | `curl http://127.0.0.1:5000/healthz`; check `--dashboard-url` |
| `spool is full` | outbox bound reached while the dashboard was unreachable | restore the dashboard and let the spool drain; raise `--spool-max-events` only with disk headroom |
| duplicate events | replay overlap after reconnect | expected; ingestion deduplicates on `event_id` |
| `UNRESOLVED` container | cgroup removed before resolution | expected; the event keeps the observed `cgroup_id` |
| no events from a local file | wrong JSONL or schema | validate with `python3 -c 'import qfense_schema...'` or inspect the bridge parse counters |

Useful commands:

```bash
python3 bridge.py --log-file events.ndjson --no-spool
python3 bridge.py --help
```

## 5. Dashboard

| Symptom | Cause | Fix |
|---|---|---|
| `refusing a non-loopback bind ...` | no dashboard password or ingest token | configure both, or use `--allow-insecure-remote` only in an isolated lab |
| login page loops | cookies blocked | allow cookies for the origin; check `QFENSE_COOKIE_SECURE` behind plain HTTP |
| `403 CSRF token missing or invalid` | stale page/session | reload the login/dashboard page and submit again |
| `401` after login | session expired | sign in again (`QFENSE_SESSION_HOURS`) |
| `503 database not ready` | SQLite unreadable or locked | check file permissions/disk; `python3 web_dashboard.py --check` |
| `413` | body over 1 MiB | reduce the payload or raise `QFENSE_MAX_CONTENT_LENGTH` deliberately |
| `500 generated CBOM failed ...` | invalid stored data or schema mismatch | run `--check`; inspect the event rows; do not bypass validation |

Database recovery:

```bash
python3 web_dashboard.py --check
python3 web_dashboard.py --backup /secure/qfense-backup.db
python3 web_dashboard.py --restore /secure/qfense-backup.db   # stop the dashboard first
```

## 6. Tests

| Symptom | Cause | Fix |
|---|---|---|
| `ModuleNotFoundError: flask` | venv not active | `. .venv/bin/activate && pip install -r requirements.txt` |
| phase3/4/5 tests fail on fixture generation | scanner/compiler fixture missing | run the runner script from the repository root; read the phase README |
| phase7 manifest test fails after editing YAML | candidate invariants changed | keep the six capabilities, read-only root, no hostNetwork, no privileged |
| `pip-audit` not found | optional tool | `pip install pip-audit` in the venv |

## 7. Collecting a diagnostic bundle

```bash
{
  uname -a
  cat /etc/os-release
  python3 --version
  clang --version | head -1
  bpftool version
  ls -l /sys/kernel/btf/vmlinux
  cat /proc/sys/kernel/perf_event_paranoid
  ./core-agent/loader --list-adapters
  kubectl get pods -n kube-system -l app=qfense-agent -o wide
  curl -sS http://127.0.0.1:5000/healthz
} > diagnostic.txt
```

Remove tokens, kubeconfigs, database contents and host paths before sharing.
