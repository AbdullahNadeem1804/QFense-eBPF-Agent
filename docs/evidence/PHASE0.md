# Phase 0 — Baseline and Event Provenance

**Status:** PASS for the bounded Phase 0 scope, with explicitly recorded limitations and deferred defects.

**Code commit under test:** `f4d1cdbb7cd5d720c1ea41905410d8912629d325`
**Baseline tag:** `qfense-pre-part-d` → `b759273cbcefa623d27c558ac11a9b0cbdbc9e66`
**Branch:** `research/part-d-phase0`
**Date (UTC):** 2026-11-27
**Repository:** `/home/abdullah/QFense-eBPF-Agent`

The evidence file itself is committed after the code commit. Its commit can be
read with:

```bash
git log -1 --format=%H -- docs/evidence/PHASE0.md
```

---

## 1. Objective

Establish a reproducible baseline for the existing QFense pipeline and add the
minimum provenance needed to trace one emitted event from the kernel through
the loader, bridge, Flask API, SQLite and dashboard.

Phase 0 does **not** implement the full schema, deduplication, retries,
event-time container attribution or multi-library instrumentation.

---

## 2. Environment

Raw file: `00-environment.txt`.

```text
date_utc=2026-11-27T22:08:50Z
repo=/home/abdullah/QFense-eBPF-Agent
branch=research/part-d-phase0
head=b759273cbcefa623d27c558ac11a9b0cbdbc9e66
tag_qfense-pre-part-d=b759273cbcefa623d27c558ac11a9b0cbdbc9e66
remote_main_via_api=b759273cbcefa623d27c558ac11a9b0cbdbc9e66
kernel=5.15.0-203-generic
os=Ubuntu 22.04.5 LTS
openssl=OpenSSL 3.0.2 15 Mar 2022 (Library: OpenSSL 3.0.2 15 Mar 2022)
clang=Ubuntu clang version 14.0.0-1ubuntu1.1
bpftool=/usr/lib/linux-tools/5.15.0-203-generic/bpftool v5.15.223
gcc=gcc (Ubuntu 11.4.0-1ubuntu1~22.04.3) 11.4.0
python=Python 3.10.12
k3s=Client Version: v1.37.2+k3s1
disk_root=/dev/mapper/ubuntu--vg-ubuntu--lv   14G   12G  1.3G  91% /
```

Remote verification: the SSH fetch failed with
`git@github.com: Permission denied (publickey)`. The GitHub REST API was used
without credentials to confirm that `main` is
`b759273cbcefa623d27c558ac11a9b0cbdbc9e66`. No credentials were printed.

```text
GET https://api.github.com/repos/AbdullahNadeem1804/QFense-eBPF-Agent/branches
main -> b759273cbcefa623d27c558ac11a9b0cbdbc9e66
feat/qfense-enterprise-upgrade -> 87360782e9f94651bd924f608fbfe2f3d7ee0ed3
```

The local `origin/main` ref was stale at `36b693d` because fetch is blocked.
The Phase 0 branch was based on the verified remote `main` SHA, not on the stale
local ref.

### Disk and privilege state

```text
/ 14G total, 12G used, 1.3G available, 91% used
inode use 19%
sudo -n true -> "sudo: a password is required"
user abdullah is in groups: sudo, docker
KUBECONFIG=/home/abdullah/.kube/config kubectl get nodes -> qfense Ready
```

The 91% disk usage is recorded as a Phase 6 risk. No cleanup was performed.

---

## 3. Baseline defects reproduced

### 3.1 Baseline build fails without `vmlinux.h`

Command on a clean extraction of `b759273`:

```bash
cd /tmp/opencode/qfense-baseline-build/core-agent
make
```

Raw output (`28-baseline-build.txt`):

```text
make: *** No rule to make target 'vmlinux.h', needed by 'probe.skel.h'.  Stop.
exit=2
```

The baseline build succeeds only after the undocumented manual step:

```bash
bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h
make
```

```text
clang -g -O2 -target bpf -D__TARGET_ARCH_x86 -I/usr/include -c probe.bpf.c -o probe.bpf.o
bpftool gen skeleton probe.bpf.o > probe.skel.h
gcc -g -Wall -O2 loader.c -o loader -lbpf -lelf -lz
exit=0
```

### 3.2 Baseline host event has no identity

A host RSA-2048 key generation while the existing DaemonSet pod was running
produced (`01-baseline-host-event.txt`):

```json
{"event_type":0,"action":"Context Created","pid":304290,"proc":"openssl","cgroup_id":26464,"algo":"RSA"}
{"event_type":1,"action":"Keygen Started","pid":304290,"proc":"openssl","cgroup_id":26464,"algo":"RSA"}
{"event_type":2,"action":"Keygen Success","pid":304290,"proc":"openssl","cgroup_id":26464,"algo":"RSA"}
```

There is no `event_id`, timestamp, source, node or agent instance. The PID was
already gone when inspected afterwards; the bridge would report `UNRESOLVED`.

### 3.3 Baseline bridge fails silently

`env -u KUBECONFIG timeout 10 python3 bridge.py`:

```text
[*] Starting K8s Log Bridge (JSON Mode)...
exit_code=0
```

The `kubectl` failure was not surfaced.

### 3.4 Baseline API defects

Raw file: `03-baseline-api-defects.txt`.

```text
duplicate_insert_statuses= 200 200
rows_after_two_posts= 2
null_status= 500
list_status= 500
missing_fields_status= 200
missing_fields_row= {"action": "Keygen Success", "algorithm": "Unknown", ...}
cbom_algorithmFamily= {'algorithmFamily': 'Unknown'}
cbom_schema_errors= 4
  - 'Unknown' is not one of [...]
  - 'RSA' is not one of [...]
```

The baseline accepted malformed non-object JSON with HTTP 500, accepted
missing fields, stored duplicates and exported a CBOM that fails the official
CycloneDX 1.7 schema.

---

## 4. Phase 0 changes

| File | Change |
|---|---|
| `core-agent/probe.h` | Added `timestamp_ns` (`__u64`) to `crypto_event_t`. |
| `core-agent/probe.bpf.c` | Set `timestamp_ns = bpf_ktime_get_ns()` in all three event paths. |
| `core-agent/loader.c` | Added `event_id`, `timestamp_monotonic_ns`, `clock_domain`, `source`, `node`, `agent_instance`; JSON-escaped strings; NUL-safe BPF string copies; non-zero exit on symbol/attach failure. |
| `core-agent/Makefile` | Added `vmlinux.h` BTF target; added location-independent debug flags; `clean` removes generated BTF header. |
| `bridge.py` | Importable functions; `--kubeconfig`, `--dashboard-url`, `--source`, `--log-file`; visible kubectl failures and exit codes; conservative cgroup resolver; provenance-preserving forwarder. |
| `web_dashboard.py` | Additive SQLite columns and in-place migration; provenance persistence/return; non-object JSON rejected with HTTP 400. |
| `templates/index.html` | Added Source and Event ID columns; replaced raw `innerHTML` rendering with `textContent`/DOM construction. |
| `daemonset.yaml` | Added Downward API env for `QFENSE_SOURCE`, `QFENSE_NODE_NAME` (`spec.nodeName`), `QFENSE_AGENT_INSTANCE` (`metadata.uid`). |
| `tests/phase0/` | 26 unit/integration tests. |
| `.github/workflows/ci.yml` | Builds from a clean tree with `make clean && make`; runs Phase 0 tests. |
| `README.md`, `docs/WHITEPAPER.md` | Build instructions, provenance documentation and honesty corrections. |

No parent-repository file, submodule pointer, branch or tag was modified. The
live DaemonSet was not changed.

### Event contract (Phase 0)

```text
event_id                 unique per emitted event (not per operation)
timestamp_monotonic_ns   bpf_ktime_get_ns(), nanoseconds since boot
clock_domain             "monotonic"
source                   sensor source
node                     node identity from Downward API or explicit host value
agent_instance           pod UID or host instance identifier
```

No `operation_id` was added. The loader cannot reliably correlate Context
Created, Keygen Started and Keygen Success across concurrent or short-lived
processes.

---

## 5. Reproducible build

### In-place build

```bash
cd core-agent
make clean
make
```

```text
bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h
clang -g -O2 -ffile-prefix-map=/home/abdullah/QFense-eBPF-Agent/core-agent=. -target bpf -D__TARGET_ARCH_x86 -I/usr/include -c probe.bpf.c -o probe.bpf.o
bpftool gen skeleton probe.bpf.o > probe.skel.h
gcc -g -Wall -O2 -ffile-prefix-map=/home/abdullah/QFense-eBPF-Agent/core-agent=. loader.c -o loader -lbpf -lelf -lz
repo_build_exit=0
```

### Clean worktree at the same commit

```bash
git worktree add --detach /tmp/opencode/qfense-phase0-clean f4d1cdbb7cd5d720c1ea41905410d8912629d325
cd /tmp/opencode/qfense-phase0-clean/core-agent
make clean
make
```

Both builds produced identical hashes despite different absolute paths:

```text
1c01bd7f7e4d66a2965e3a757a6ccbfdb1e24ff23c417461a4fe7ac7d44f3a1d  loader
3571a6aa132626ad6206cb574e0b2ba90508e81e8ba0eb551451057fabec3d47  probe.bpf.o
```

This was only true after adding `-ffile-prefix-map=$(CURDIR)=.`. The first
clean-worktree attempt produced different hashes because DWARF recorded the
absolute build directory. That observation is itself recorded in
`19-clean-worktree.txt` and `20-repro-build.txt`.

### Clean worktree tests

Raw file: `21-clean-worktree-tests.txt`.

```text
Ran 26 tests in 0.323s

OK
tests_exit=0
```

---

## 6. Tests

### 6.1 Unit and integration suite

Raw file: `05-unit-tests.txt`.

```text
test_array_body_is_rejected_with_400 ... ok
test_legacy_database_is_migrated_in_place ... ok
test_missing_fields_are_accepted_for_backward_compatibility ... ok
test_null_body_is_rejected_with_400 ... ok
test_observed_at_is_server_receive_time_not_kernel_time ... ok
test_provenance_is_persisted_and_returned ... ok
test_defaults_match_existing_behavior ... ok
test_kubeconfig_and_replay_arguments ... ok
test_event_id_is_preserved_and_container_is_added ... ok
test_json_array_is_rejected ... ok
test_json_object_is_accepted ... ok
test_malformed_json_is_rejected ... ok
test_missing_source_uses_bridge_fallback ... ok
test_startup_banner_is_ignored ... ok
test_container_cgroup_without_parsable_id_is_unresolved ... ok
test_docker_cgroup_id_is_shortened ... ok
test_host_systemd_slice_is_host_process ... ok
test_invalid_pid_is_unresolved ... ok
test_kubernetes_cgroup_v2_id_is_shortened ... ok
test_missing_process_is_unresolved ... ok
test_unknown_cgroup_is_not_guessed_as_host ... ok
test_delivery_failure_is_counted_and_reported ... ok
test_events_are_posted_and_garbage_is_ignored ... ok
test_malformed_json_is_counted ... ok
test_event_id_survives_the_whole_pipeline ... ok
test_three_events_keep_three_distinct_ids ... ok

----------------------------------------------------------------------
Ran 26 tests in 0.289s
OK
```

One test initially failed: host cgroup v2 detection did not account for the
`0::` prefix in `/proc/<pid>/cgroup`. The resolver was fixed to extract the
path component; the test was not weakened.

### 6.2 Test matrix

| Case | Result | Evidence |
|---|---|---|
| Clean checkout build | PASS | `20-repro-build.txt` |
| Location-independent binary hash | PASS | `20-repro-build.txt` |
| Host RSA positive (Docker, host library) | PASS, 3 events | `22-final-runtime.txt` |
| Host RSA positive (Kubernetes pod, Downward API) | PASS, 3 events | `23-final-k8s.txt` |
| Container-local OpenSSL negative control | PASS, 0 events | `24-final-negative.txt` |
| Host control after negative test | PASS, 3 events | `24-final-negative.txt` |
| Distinct `event_id` for three events | PASS | `08-final-host-verification.txt` |
| Monotonic timestamp bounds | PASS | `08-final-host-verification.txt` |
| Bridge visible kubeconfig failure | PASS, exit 2 | `15-bridge-fail-a.txt` |
| Bridge visible kubectl connection failure | PASS, exit 2 | `15-bridge-fail-b.txt` |
| Bridge visible missing kubectl | PASS, exit 2 | `15-bridge-fail-c.txt` |
| Loader → bridge → Flask → SQLite → API | PASS | `25-final-e2e.txt` |
| SSE carries provenance | PASS | `26-final-sse-cbom.txt` |
| Dashboard renders Source / Event ID safely | PASS | `27-final-dashboard.txt` |
| Official CycloneDX 1.7 validation | FAIL (baseline defect) | `26-final-sse-cbom.txt` |
| Duplicate insert prevention | FAIL (Phase 1 scope) | `26-final-sse-cbom.txt` |

---

## 7. Host positive test

### 7.1 Docker host test

The loader was built at commit `f4d1cdb` (`loader` SHA-256
`1c01bd7f7e4d66a2965e3a757a6ccbfdb1e24ff23c417461a4fe7ac7d44f3a1d`) and run
in a privileged Docker container with `--pid=host` and the host `/lib` mounted
at `/host/lib`, reproducing the DaemonSet's attachment model.

Raw file: `22-final-runtime.txt`.

```json
{"event_id":"phase0-final-1795818456-405803773379949-307078-0","event_type":0,"action":"Context Created","pid":307078,"proc":"openssl","cgroup_id":26464,"algo":"RSA","timestamp_monotonic_ns":405803773379949,"clock_domain":"monotonic","source":"host-docker-core-agent","node":"qfense","agent_instance":"phase0-final-1795818456"}
{"event_id":"phase0-final-1795818456-405803774249882-307078-1","event_type":1,"action":"Keygen Started","pid":307078,"proc":"openssl","cgroup_id":26464,"algo":"RSA","timestamp_monotonic_ns":405803774249882,"clock_domain":"monotonic","source":"host-docker-core-agent","node":"qfense","agent_instance":"phase0-final-1795818456"}
{"event_id":"phase0-final-1795818456-405803959990090-307078-2","event_type":2,"action":"Keygen Success","pid":307078,"proc":"openssl","cgroup_id":26464,"algo":"RSA","timestamp_monotonic_ns":405803959990090,"clock_domain":"monotonic","source":"host-docker-core-agent","node":"qfense","agent_instance":"phase0-final-1795818456"}
```

Verification (`08-final-host-verification.txt`):

```text
events= 3
required_fields_present= True
distinct_event_ids= 3
same_pid= True
timestamps_strictly_increasing= True
clock_domains= {'monotonic'}
sources= {'host-docker-core-agent'}
nodes= {'qfense'}
instances= {'phase0-final-1795818456'}
timestamp_seconds= [405803.773, 405803.774, 405803.96]
host_uptime_seconds_at_check= 406042.29
timestamps_precede_check_and_are_recent= True
event_sequence= [0, 1, 2]
```

The timestamps are monotonic nanoseconds since boot and fall within the host
uptime window. They were not interpreted as UTC.

### 7.2 Kubernetes Downward API test

A temporary privileged pod in `default` ran the same committed `loader` via a
hostPath mount, with:

```yaml
env:
- name: QFENSE_SOURCE
  value: kubernetes-core-agent
- name: QFENSE_NODE_NAME
  valueFrom: {fieldRef: {fieldPath: spec.nodeName}}
- name: QFENSE_AGENT_INSTANCE
  valueFrom: {fieldRef: {fieldPath: metadata.uid}}
```

Raw files: `16-k8s-startup.txt`, `23-final-k8s.txt`.

```text
[*] Provenance: source=kubernetes-core-agent node=qfense agent_instance=990609d1-bbe5-45f8-8383-bbc7b8c4be06
```

```json
{"event_id":"990609d1-bbe5-45f8-8383-bbc7b8c4be06-405817012293898-307422-0","event_type":0,"action":"Context Created","pid":307422,"proc":"openssl","cgroup_id":26464,"algo":"RSA","timestamp_monotonic_ns":405817012293898,"clock_domain":"monotonic","source":"kubernetes-core-agent","node":"qfense","agent_instance":"990609d1-bbe5-45f8-8383-bbc7b8c4be06"}
{"event_id":"990609d1-bbe5-45f8-8383-bbc7b8c4be06-405817013188401-307422-1","event_type":1,"action":"Keygen Started","pid":307422,"proc":"openssl","cgroup_id":26464,"algo":"RSA","timestamp_monotonic_ns":405817013188401,"clock_domain":"monotonic","source":"kubernetes-core-agent","node":"qfense","agent_instance":"990609d1-bbe5-45f8-8383-bbc7b8c4be06"}
{"event_id":"990609d1-bbe5-45f8-8383-bbc7b8c4be06-405817142930086-307422-2","event_type":2,"action":"Keygen Success","pid":307422,"proc":"openssl","cgroup_id":26464,"algo":"RSA","timestamp_monotonic_ns":405817142930086,"clock_domain":"monotonic","source":"kubernetes-core-agent","node":"qfense","agent_instance":"990609d1-bbe5-45f8-8383-bbc7b8c4be06"}
```

The temporary pod was deleted. The live DaemonSet was not modified and still
runs the older `qfense-core:v1` image. Importing a newly built image into K3s
requires root and was not performed.

---

## 8. Container negative control

A separate Ubuntu 22.04 container received copies of the host `openssl`,
`libcrypto.so.3` and `libssl.so.3`. The copied `libcrypto.so.3` had the same
SHA-256 but a different device/inode, so it is a distinct file identity from the
host library to which the uprobe is attached.

Raw file: `24-final-negative.txt`.

```text
loader_sha256=1c01bd7f7e4d66a2965e3a757a6ccbfdb1e24ff23c417461a4fe7ac7d44f3a1d
container_openssl_exit=0
events_before_container=0
events_after_container=0
new_events_container=0
events_after_host_control=3
new_events_host_control=3
host_libcrypto_inode=64768:402806
container_libcrypto_inode=92:688660
```

The container key generation succeeded (`exit=0`) but produced zero events. A
host key generation immediately afterward produced three events, proving that
the sensor was still active. This is the expected limitation of the
host-library-bound attachment model, not fabricated attribution.

**Conclusion:** container-local library instrumentation is **not implemented
and not validated**. It belongs to Phase 2.

---

## 9. Bridge failure visibility

Raw files: `15-bridge-fail-a.txt`, `15-bridge-fail-b.txt`,
`15-bridge-fail-c.txt`.

Invalid kubeconfig path:

```text
[FATAL] kubeconfig not found: /nonexistent/kubeconfig
exit=2
```

Unreachable cluster through the default resolver:

```text
[*] Starting QFense Kubernetes log bridge (JSON mode)...
[FATAL] Kubernetes log access unavailable: `kubectl get pods ...` exited 1:
... The connection to the server localhost:8080 was refused ...
exit=2
```

Missing `kubectl`:

```text
[FATAL] kubectl executable not found: /nonexistent/kubectl
exit=2
```

With the explicit working kubeconfig, the preflight succeeds:

```text
[*] Kubernetes log access OK; streaming 1 agent pod(s) from namespace kube-system.
```

The default kubectl resolution fails because `/etc/rancher/k3s/k3s.yaml` is not
readable by the user. The bridge reports this; it does not exit silently.
The working path is `/home/abdullah/.kube/config`, passed with `--kubeconfig`.

Dashboard delivery failures are also visible:

```text
[!] Delivery failed for event_id=<missing>: dashboard request failed: ... Connection refused
```

`<missing>` is expected here: the live DaemonSet still runs the pre-Phase-0
agent, which does not emit `event_id`.

---

## 10. Loader → bridge → Flask → SQLite → API trace

Raw file: `25-final-e2e.txt`.

A fresh Flask/SQLite instance was started on `127.0.0.1:5011`. The bridge
replayed the real Kubernetes event file (`23-final-k8s.txt`):

```text
[>] Accepted: Context Created - RSA (source=kubernetes-core-agent, container=UNRESOLVED, event_id=990609d1-bbe5-45f8-8383-bbc7b8c4be06-405817012293898-307422-0)
[>] Accepted: Keygen Started - RSA (source=kubernetes-core-agent, container=UNRESOLVED, event_id=990609d1-bbe5-45f8-8383-bbc7b8c4be06-405817013188401-307422-1)
[>] Accepted: Keygen Success - RSA (source=kubernetes-core-agent, container=UNRESOLVED, event_id=990609d1-bbe5-45f8-8383-bbc7b8c4be06-405817142930086-307422-2)
[*] Replay complete: {'received': 3, 'delivered': 3, 'parse_errors': 0, 'delivery_errors': 0}
bridge_exit=0
```

API/SQLite verification:

```text
loader_count= 3 api_count= 3 sqlite_count= 3
api_ids_match= True
sqlite_ids_match= True
sources= {'kubernetes-core-agent'}
nodes= {'qfense'}
instances= {'990609d1-bbe5-45f8-8383-bbc7b8c4be06'}
clock_domains= {'monotonic'}
observed_at= 2026-11-27T22:28:52.641929Z
```

`observed_at` is the server receive time and is distinct from
`timestamp_monotonic_ns`.

SSE (`26-final-sse-cbom.txt`):

```text
data: {"pid": 9999, ..., "event_id": "final-sse-check", "timestamp_monotonic_ns": 1234567890123, "clock_domain": "monotonic", "source": "sse-test-source", "node": "qfense", "agent_instance": "sse-test"}
```

Dashboard template (`27-final-dashboard.txt`):

```text
'Source'_present= True
'Event ID'_present= True
'data.event_id'_present= True
'textContent'_present= True
'/api/v1/events'_present= True
'/stream'_present= True
innerHTML_absent= True
```

`container=UNRESOLVED` is honest: the bridge replayed the events after the
`openssl` PIDs had exited. This is the attribution race that Phase 2 must fix.
No container ID was invented.

---

## 11. CBOM baseline defect (not fixed in Phase 0)

Raw file: `26-final-sse-cbom.txt`.

```text
cbom_specVersion= 1.7
cbom_components= 2
cbom_first_algorithmProperties= {'algorithmFamily': 'RSA'}
official_1_7_schema_errors= 2
  - 'RSA' is not one of ['3DES', '3GPP-XOR', ...]
  - 'RSA' is not one of ['3DES', '3GPP-XOR', ...]
```

Generic `RSA` is not a valid CycloneDX 1.7 `algorithmFamily` value. The exporter
was intentionally left unchanged in Phase 0. The output must not be described
as a compliant CBOM until Phase 1 fixes and validates it.

---

## 12. Remaining defects and deferred work

| Item | Status | Phase |
|---|---|---|
| Container-local library instrumentation | Not implemented; negative control reproduced | Phase 2 |
| Event-time cgroup / PID reuse | Not implemented; replay shows `UNRESOLVED` | Phase 2 |
| Schema v1 and strict validation | Not implemented | Phase 1 |
| Duplicate insert prevention | Not implemented; 2 rows for the same `event_id` | Phase 1 |
| Bridge retry/backoff/durable queue | Not implemented; failures are visible but not retried | Phase 1 |
| CycloneDX 1.7 valid export | Fails official schema | Phase 1 |
| SSE per-client bounded queues | Shared queue unchanged | Phase 1 / Phase 7 |
| DaemonSet rollout of new image | Blocked on root image import; live pod still runs old image | Phase 0 follow-up / Phase 7 |
| Performance benchmark | Prior claim downgraded to one-run preliminary | Phase 6 |
| Disk at 91% | Not cleaned | Phase 6 prerequisite |

### Security notes

- The dashboard now renders fields with `textContent` and DOM construction; the
  template contains no `innerHTML`.
- The API rejects non-object JSON with HTTP 400.
- No authentication or CSRF protection exists yet; this is Phase 7 work.
- The agent remains privileged with `hostPID`; the privileges were not reduced
  in Phase 0.
- No kubeconfig, token, key or password was printed or committed.

---

## 13. Rollback

The baseline is preserved:

```bash
git rev-parse qfense-pre-part-d^{commit}
# b759273cbcefa623d27c558ac11a9b0cbdbc9e66
```

Rollback options:

```bash
# Revert the Phase 0 commit(s) on the research branch
git revert --no-edit f4d1cdbb7cd5d720c1ea41905410d8912629d325

# Or return the branch to the baseline tag (does not touch main)
git checkout research/part-d-phase0
git reset --hard qfense-pre-part-d^{commit}
```

The SQLite migration is additive. A downgrade must tolerate the extra columns;
no column is dropped. The live DaemonSet was never modified, so no Kubernetes
rollback is required for Phase 0.

---

## 14. Next-phase prerequisites

Before Phase 1:

1. Decide whether the live DaemonSet should be rebuilt/reimported, which needs
   the root command documented in the README.
2. Preserve the baseline tag and the feature branch
   `feat/qfense-enterprise-upgrade`.
3. Free disk space or approve targeted cleanup before Phase 6 image-heavy work.
4. Confirm the CycloneDX 1.7 schema source and validation method for Phase 1.
5. Keep the container negative control as a regression test for Phase 2.

Phase 1 was not started.
