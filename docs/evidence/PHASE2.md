# Phase 2 — Container library and workload attribution

Status: implemented and live-verified on the single-node K3s cluster.
Phase 3 has not been started.

- Branch: `phase2-attribution`
- Base: `eb31a67` (`phase1 gap2: per-pod log checkpoints and recovery evidence`)
- Agent: CO-RE, libbpf 0.5.0, kernel `5.15.0-203-generic`
- Cluster: K3s `v1.37.2+k3s1`, node `qfense`

## 1. Scope

Phase 2 integrates the container-local OpenSSL discovery POC into the real
`core-agent/loader.c`. The host `libcrypto.so.3` attachment is preserved. The
agent now periodically discovers additional `libcrypto.so.3` objects mapped by
running processes, verifies each object through `/proc/<pid>/map_files`, and
attaches one uprobe set per unique library object.

The phase delivers:

- host and container-local capture from the same agent;
- process identity that survives PID reuse;
- library identity by path and `(st_dev, st_ino)`;
- event-time cgroup, container ID and pod UID;
- duplicate-attachment prevention and lifecycle cleanup;
- explicit reporting of unsupported or unreadable libraries;
- a strict v1.1 event contract while keeping v1.0 valid;
- real DaemonSet verification with a separate test image tag and rollback.

`namespace` and `pod_name` are emitted as `UNRESOLVED` unless node-local
evidence supplies them. Phase 2 deliberately does not invent them. The pod UID
and container ID are exact and are the workload attribution anchors.

## 2. POC audit findings

The reviewed POC is `core-agent/container_loader.c`.

| Area | Finding | Phase 2 decision |
| --- | --- | --- |
| Maps scanning | Reads `/proc/<pid>/maps`, filters on `libcrypto.so.3`, ignores thread leaders and inode 0. | Kept, with bounded PID/library counts. |
| `map_files` resolution | Converts each mapping range to `/proc/<pid>/map_files/<start>-<end>`. | Kept; the attach handle is the verified map-file, not the process path. |
| Device/inode verification | Compares the maps device/inode with `stat(map_files)` and rejects mismatches. | Kept; mismatch is reported, never attached. |
| Attachment model | Deduplicates by `(st_dev, st_ino)` and attaches with `pid=-1`. The link is inode-wide, not process-wide. | Kept. Deduplication by inode is correct **because** one link set covers every process mapping that object. Separate inodes, including identical content in two containers, still get separate links. |
| Host coordination | Host inode is excluded from container-local discovery because the host attachment already covers it. | Kept. This is the reason host and container-local sources do not double-emit. |
| PID reuse | POC only records the event PID and cgroup at handling time; a reused PID could inherit state/cache. | Replaced by `(TGID, task->start_boottime)` in BPF and process identity `TGID:start_ns` in the event. |
| Shared libraries | One inode-wide link set covers all processes mapping the same object. | Verified with two processes in one container and three concurrent keygens. |
| Lifecycle | POC had no restart recovery and only a grace window. | Real agent rescans periodically, reattaches after restart, detaches after process/pod exit, and guards inode reuse with size/mtime. |
| Deleted mappings | Symbols cannot be reliably reopened from a path that no longer names the object. | Reported as `deleted_mapping` and skipped. |
| Limits | 64 attachments, 256 seen libraries, 1 s scan, 15 s grace in the POC. | 128 attachments (256 hard cap), 1024 seen objects, 3 s default scan, 15 s grace. |
| Unsupported library | No symbols or a non-ELF object. | Reported as `missing_symbols`; no attachment. |
| Restart recovery | None in the POC. | Every start attaches the host library and rescans `/proc`; no stale in-memory state is trusted. |

### Inode-wide vs PID-specific links

The agent never creates one link per PID. A uprobe attached with `pid=-1`
against a verified `map_files` object fires for every process that maps that
inode. Therefore deduplicating by `(st_dev, st_ino)` is the correct key for this
attachment model. If a future model needs per-PID links (for per-process
filtering or different offsets), the key would have to include the process
identity as well. The code comment in `loader.c` records this condition.

## 3. Identity model

| Identity | Source | Event field | Missing evidence |
| --- | --- | --- | --- |
| Sensor / instance | `QFENSE_SOURCE`, `QFENSE_NODE_NAME`, `QFENSE_AGENT_INSTANCE` | `source`, `node`, `agent_instance` | fixed `unknown` only if unset |
| Process | `bpf_get_current_pid_tgid()` | `pid`, `tgid`, `tid` | never guessed |
| Process start | `task->start_boottime` plus `/proc/<pid>/stat` field 22 | `process_start_time_ns`, `process_identity` | `0` / `UNRESOLVED` |
| Library object | verified `/proc/<pid>/map_files` path and `stat` | `library_path`, `library_dev`, `library_ino`, `library_id` | `UNRESOLVED`, `0` |
| Event-time cgroup | `bpf_get_current_cgroup_id()` | `cgroup_id` | 0 when unavailable |
| Container | event-time `/proc/<pid>/cgroup`, validated against process start identity | `container`, `container_id` | `UNRESOLVED` |
| Pod | pod UID parsed from the container cgroup path | `pod_uid` | `UNRESOLVED` |
| Namespace / pod name | require Kubernetes API lookup, not present in node-local cgroup evidence | `namespace`, `pod_name` | `UNRESOLVED` |
| Node | Downward API `spec.nodeName` | `node` | `unknown` |

A live process with a different start time than the event is treated as a
reused PID and stays `UNRESOLVED`. A cached identity is only reused when the
cached start time matches the event start time.

`library_dev` is the agent-observed `st_dev` from the verified `map_files`
object. It can differ from the device number seen by `stat` inside the
container and changes when a container is recreated. `(dev, ino)` is stable for
the object's lifetime and is the attachment key; it is not a portable content
identifier. Correlate across recreations with the container ID, pod UID and
library path.

## 4. Wire contract and persistence

### Schema v1.1

`schemas/event-v1.1.schema.json` is a strict contract. It adds:

`tgid`, `tid`, `process_start_time_ns`, `process_identity`, `library_id`,
`library_path`, `library_dev`, `library_ino`, `container`, `container_id`,
`pod_uid`, `namespace`, `pod_name`.

`event-v1.schema.json` is unchanged and still validates v1.0 events. A producer
must claim the version it actually emits; `qfense_schema.validate_event()`
accepts `1.0` and `1.1` and rejects everything else.

### Dashboard

Migration 5 adds the Phase 2 columns to `events` and
`events_dedup_archive`. The historical `container_id` column remains the short
display identity (`"Host Process"`, 12-hex container prefix, or
`"UNRESOLVED"`). The full container ID is stored in `container_full_id`.
Existing rows keep `NULL` for the new columns; nothing is back-filled from the
current process table.

The dashboard persists the Phase 2 fields from `/api/v1/ingest`, and the bridge
passes them through without rewriting loader-provided container identity.

## 5. Discovery and lifecycle design

- The host library is attached once at startup from
  `/host/lib/x86_64-linux-gnu/libcrypto.so.3`. Its `(dev, ino)` is recorded and
  excluded from container discovery.
- Every scan reads `/proc`, selects thread-group leaders, reads each `maps`,
  resolves `libcrypto.so.3` mappings through `map_files`, checks
  `S_ISREG`, and compares maps device/inode with `stat`.
- A library already active under the same `(dev, ino)` is reused. Size and
  mtime are also compared; an inode that now names a different object is
  detached and reattached.
- New objects get three links: context entry, keygen entry, keygen return.
  Each link carries an agent-local `bpf_cookie` (`library_id`). A partial
  attach is destroyed.
- Objects not seen within the grace window are detached. The host attachment is
  exempt from the grace window.
- Deleted mappings, unreadable `map_files`, non-regular files, identity
  mismatches, missing symbols, and a full attachment table are reported on
  stderr with a 60 s rate limit per detail.
- Shutdown destroys every link, including the host link.

## 6. libbpf and kernel verification

Installed version: `libbpf 1:0.5.0-1ubuntu22.04.1`.
Target kernel: `5.15.0-203-generic`.

Verified in the installed headers and by live execution:

- `bpf_program__attach_uprobe_opts()` and `struct bpf_uprobe_opts.bpf_cookie`
  exist in libbpf 0.5.0.
- `bpf_get_attach_cookie()` is helper 174 in the installed helper definitions.
- `struct task_struct` in the generated `vmlinux.h` has
  `pid`, `tgid`, and `start_boottime`.
- The BPF object loads and the host + two container attachments fire on the
  live kernel.

The `tracked_pids` map is now `BPF_MAP_TYPE_LRU_HASH` and keyed by
`(TGID, start_time_ns)`. This bounds memory and prevents algorithm state from
crossing a PID reuse.

## 7. Test matrix

| # | Scenario | Result | Evidence |
| --- | --- | --- | --- |
| 1 | Host OpenSSL capture | PASS | `Host Process`, `64768:402806`, `/lib/x86_64-linux-gnu/libcrypto.so.3` |
| 2 | Container-local OpenSSL | PASS | pod events on `/usr/lib/.../libcrypto.so.3` and `/opt/lib/libcrypto.so.3` |
| 3 | Two containers, different copies | PASS | `199:575783` vs `192:691717` in the docker run; `110:575783` vs `108:692359` in the final DaemonSet run |
| 4 | Two processes sharing one inode | PASS | one `[attach]` per inode with two live processes; three concurrent keygens still attributed correctly |
| 5 | Multiple pods concurrent keygen | PASS | 3 successes per pod, distinct containers and inodes |
| 6 | Container recreation | PASS | old `192:691717` detached; new `196:691840` attached with the new container ID |
| 7 | Process exit during discovery | PASS | short-lived keygens during a 200 ms scan produced no crash; normal exit detached via `not_seen_within_grace` |
| 8 | PID reuse | PASS | identity harness: same PID with a new start time is `UNRESOLVED`, never inherits the old container |
| 9 | Deleted library mapping | PASS | `[unsupported] ... mapped=/tmp/libcrypto.so.3 (deleted) deleted_mapping` |
| 10 | Unsupported library | PASS | `[unsupported] ... missing_symbols ctx=0x0 keygen=0x0` |
| 11 | Agent restart | PASS | every start re-attached host + container objects and emitted new events |
| 12 | DaemonSet restart | PASS | deleted the agent pod, new pod re-attached all three libraries and attributed a post-restart keygen |
| 13 | No duplicate attachment | PASS | one attach per `(dev, ino)` across repeated scans |
| 14 | Attachment cleanup | PASS | detach on process exit, pod deletion, recreation, and shutdown |
| 15 | Actual libraries receive probes | PASS | event `library_path`/`library_dev`/`library_ino` match the mapped library in the target process |
| 16 | Phase 0/1 regressions | PASS | 26 + 95 tests |
| 17 | Phase 2 unit/contract tests | PASS | 17 tests + 16 identity-harness checks |

### Selected live output

Host + two container attachments in the final DaemonSet run:

```text
[attach] id=1 dev=64768 ino=402806 pid=0 map_path=/host/lib/x86_64-linux-gnu/libcrypto.so.3 mapped=/lib/x86_64-linux-gnu/libcrypto.so.3 host=1
[attach] id=2 dev=110 ino=575783 pid=478181 map_path=/proc/478181/map_files/7f2c93ce5000-7f2c93d97000 mapped=/usr/lib/x86_64-linux-gnu/libcrypto.so.3 host=0
[attach] id=3 dev=108 ino=692359 pid=478222 map_path=/proc/478222/map_files/7f2de2676000-7f2de2728000 mapped=/opt/lib/libcrypto.so.3 host=0
```

Final DaemonSet keygen attribution:

```text
e255590547b1  cid=e255590547b1...  uid=a0784237-ca9a-48d4-8346-ab0d29c524de  lib=110:575783   /usr/lib/x86_64-linux-gnu/libcrypto.so.3
b3baaedb436f  cid=b3baaedb436f...  uid=17bef64f-8bc0-4c96-87b5-af361d2dde9a  lib=108:692359   /opt/lib/libcrypto.so.3
Host Process  cid=UNRESOLVED             uid=UNRESOLVED                            lib=64768:402806  /lib/x86_64-linux-gnu/libcrypto.so.3
```

Library identity cross-check from the docker run: the inode reported in the
event is the inode mapped by the target process, not a host or sibling
container object.

```text
pod1 maps:  7f7bd4473000-7f7bd4525000 r--p 00000000 00:c7 575783 /usr/lib/x86_64-linux-gnu/libcrypto.so.3
pod1 event: "library_dev":199,"library_ino":575783,"library_path":"/usr/lib/x86_64-linux-gnu/libcrypto.so.3"

pod2 maps:  7f1866129000-7f18661db000 r--p 00000000 00:c0 691717 /opt/lib/libcrypto.so.3
pod2 event: "library_dev":192,"library_ino":691717,"library_path":"/opt/lib/libcrypto.so.3"
```

Container recreation:

```text
[detach] id=2 dev=192 ino=691717 ... reason=not_seen_within_grace
[attach] id=3 dev=196 ino=691840 pid=466923 map_path=/proc/466923/map_files/... mapped=/opt/lib/libcrypto.so.3
```

Deleted and unsupported mappings:

```text
[unsupported] pid=465053 mapped=/tmp/libcrypto.so.3 (deleted) deleted_mapping
[unsupported] dev=196 ino=691820 path=/proc/465128/map_files/... mapped=/tmp/libcrypto.so.3 missing_symbols ctx=0x0 keygen=0x0
```

## 8. Real DaemonSet integration

The production manifest already provides the required context: `hostPID`,
`hostNetwork`, privileged, `/host/lib` mounted from host `/lib`, and
`QFENSE_NODE_NAME`/`QFENSE_AGENT_INSTANCE` from the Downward API. No privilege
or mount change was needed for Phase 2.

Test image tag: `qfense-core:phase2-test` (never `qfense-core:v1`).

Rollout that was used:

```bash
docker build -t qfense-core:phase2-test core-agent
docker save qfense-core:phase2-test | \
  docker run --rm -i --privileged \
    -v /run/k3s/containerd/containerd.sock:/run/k3s/containerd/containerd.sock \
    -v /usr/local/bin/k3s:/k3s:ro ubuntu:22.04 \
    /k3s ctr -a /run/k3s/containerd/containerd.sock -n k8s.io images import -

kubectl -n kube-system set image ds/qfense-agent \
  qfense-agent=qfense-core:phase2-test
kubectl -n kube-system rollout status ds/qfense-agent --timeout=180s
```

The DaemonSet was then rolled back to `qfense-core:v1` and is running v1 now.

### Rollback instructions

K3s garbage-collects unreferenced images aggressively. With
`imagePullPolicy: Never`, rolling back after the old pod is gone can produce
`ErrImageNeverPull`. Import `qfense-core:v1` before or during rollback:

```bash
docker save qfense-core:v1 | \
  docker run --rm -i --privileged \
    -v /run/k3s/containerd/containerd.sock:/run/k3s/containerd/containerd.sock \
    -v /usr/local/bin/k3s:/k3s:ro ubuntu:22.04 \
    /k3s ctr -a /run/k3s/containerd/containerd.sock -n k8s.io images import -

kubectl -n kube-system set image ds/qfense-agent \
  qfense-agent=qfense-core:v1
kubectl -n kube-system rollout status ds/qfense-agent --timeout=150s
kubectl -n kube-system get ds qfense-agent \
  -o jsonpath='{.spec.template.spec.containers[0].image}{"\n"}'
```

If the new pod reports `ErrImageNeverPull`, re-run the import and wait; kubelet
will start the container without another manifest change.

## 9. Regression and reproduction

Run the automated suite:

```bash
./tests/phase2/run_tests.sh
```

It runs:

- `tests/phase0` — 26 tests
- `tests/phase1` — 95 tests
- `tests/phase2` — 17 tests
- `tests/phase2/identity_harness.c` — 16 direct loader identity checks

The two Phase 1 migration tests that asserted the literal list `[1, 2, 3, 4]`
now derive the expected list from `wd.MIGRATIONS`. This keeps them valid when
Phase 2 adds migration 5 without weakening any persistence assertion.

### Reproducing the live checks

1. Apply the two workload manifests from
   `docs/evidence/phase1-followup/manifests/` and start a long-lived
   `openssl speed` in each pod so the library is mapped before the measured
   keygen.
2. Run the agent in a privileged, host-PID container with
   `-v /lib:/host/lib:ro` and `-v /sys/kernel/tracing:/sys/kernel/tracing`.
3. Run `openssl genpkey` in each pod and on the host.
4. Compare event `library_ino` with
   `grep libcrypto /proc/<openssl-pid>/maps` inside the pod.
5. Kill the pod process or delete/recreate the pod and observe
   `not_seen_within_grace` detach and reattach.

## 10. Limitations and Phase 3 boundary

- `namespace` and `pod_name` are `UNRESOLVED` because they are not derivable
  from node-local cgroup evidence. The pod UID and container ID are exact. A
  Kubernetes API enrichment step would be a separate, opt-in change.
- The host library is attached once at startup. A host OpenSSL package upgrade
  during agent lifetime requires a DaemonSet restart. Container objects are
  rescanned and are protected against inode reuse by size/mtime.
- The default host path is Ubuntu's
  `/lib/x86_64-linux-gnu/libcrypto.so.3` under the `/host/lib` mount. A node
  with a different layout must pass `--host-lib` in the DaemonSet container
  arguments; a missing host library is a fatal startup error rather than
  silent loss of host coverage.
- Deleted library mappings remain unsupported; symbols cannot be reliably
  reopened after the path disappears.
- The attachment table is bounded (128 active by default, 256 hard cap). A full
  table is reported rather than silently dropping coverage.
- There is no persistence of attachments across restart. Recovery is a rescan,
  which is simpler and avoids trusting stale inode identities.
- Phase 2 stops here. Phase 3 work (additional libraries, API enrichment,
  policy, or persistence) has not been started.
