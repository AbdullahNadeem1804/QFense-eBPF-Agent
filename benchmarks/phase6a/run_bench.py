#!/usr/bin/env python3
"""Phase 6A paired benchmark harness.

Design
------
For each workload, the same binary and the same arguments are run:

  * baseline: the QFense DaemonSet is removed from the node
  * agent:    the QFense DaemonSet is running the validated Phase 2 loader

Each pair is run with a randomized order. One warm-up run per mode is executed
before the 10 recorded pairs. Every trial records elapsed time, CPU time, peak
RSS, agent CPU/RSS and (for key-generation workloads) expected versus observed
event counts and per-event log latency.

The agent is the real CO-RE loader. It is deployed from the repository source
into ``qfense-bench-agent:v1`` so the Phase 2 container-local discovery path is
present. The original DaemonSet image is restored at the end.

Outputs
-------
raw/trials.csv          one row per trial
raw/event_latencies.csv one row per collected agent event
raw/run.json            run metadata and configuration
"""

import argparse
import csv
import datetime
import json
import os
import random
import re
import subprocess
import sys
import time
from pathlib import Path

BENCH = Path(__file__).resolve().parent
REPO = BENCH.parents[1]
RAW = BENCH / "raw"
BIN = BENCH / "bench-workload"
TLS_SCRIPT = BENCH / "tls_workload.py"
KUBECONFIG = os.environ.get("KUBECONFIG", "/home/abdullah/.kube/config")

NAMESPACE = "kube-system"
DAEMONSET = "qfense-agent"
BENCH_IMAGE = "qfense-bench-agent:v1"
ORIGINAL_IMAGE = "qfense-core:v1"
BENCH_POD = "qfense-bench-pod"
BENCH_NAMESPACE = "default"

CLK_TCK = os.sysconf("SC_CLK_TCK")

WORKLOADS = {
    "rsa2048": {
        "kind": "host",
        "args": ["--algo", "rsa", "--iterations", "20", "--bits", "2048"],
        "iterations": 20,
        "expected": 60,
    },
    "ec_p256": {
        "kind": "host",
        "args": ["--algo", "ec", "--iterations", "200", "--curve", "prime256v1"],
        "iterations": 200,
        "expected": 600,
    },
    "openssl_sha256": {
        "kind": "host",
        "args": [
            "--algo",
            "sha256",
            "--iterations",
            "200",
            "--bytes",
            "1048576",
        ],
        "iterations": 200,
        "expected": 0,
    },
    "concurrent_rsa": {
        "kind": "concurrent",
        "procs": 4,
        "args": ["--algo", "rsa", "--iterations", "10", "--bits", "2048"],
        "iterations": 40,
        "expected": 120,
    },
    "high_volume_ec": {
        "kind": "host",
        "args": ["--algo", "ec", "--iterations", "2000", "--curve", "prime256v1"],
        "iterations": 2000,
        "expected": 6000,
    },
    "container_rsa": {
        "kind": "container",
        "args": ["--algo", "rsa", "--iterations", "20", "--bits", "2048"],
        "iterations": 20,
        "expected": 60,
    },
    "tls_handshake": {
        "kind": "tls",
        "handshakes": 20,
        "iterations": 20,
        "expected": None,
        "proc_filter": "openssl",
    },
}


def now_ns():
    return time.time_ns()


def boot_wall_ns():
    return time.time_ns() - time.clock_gettime_ns(time.CLOCK_MONOTONIC)


def parse_rfc3339_ns(value):
    """Parse an RFC3339Nano timestamp without losing sub-microsecond digits.

    ``datetime.strptime`` accepts at most six fractional digits, while kubelet
    log timestamps carry nine. The fraction is therefore parsed as an integer
    and added to the whole-second epoch value.
    """
    value = value.strip()
    if value.endswith("Z"):
        value = value[:-1]
    if "." in value:
        base, fraction = value.split(".", 1)
        fraction = (fraction + "000000000")[:9]
    else:
        base, fraction = value, "000000000"
    parsed = datetime.datetime.strptime(base, "%Y-%m-%dT%H:%M:%S")
    epoch = datetime.datetime(1970, 1, 1)
    delta = parsed - epoch
    whole_seconds = delta.days * 86400 + delta.seconds
    return whole_seconds * 1_000_000_000 + int(fraction)


def run(command, check=False, timeout=180, env=None, capture=True):
    result = subprocess.run(
        command,
        capture_output=capture,
        text=True,
        timeout=timeout,
        env=env,
    )
    if check and result.returncode != 0:
        raise RuntimeError(
            f"command failed ({result.returncode}): {command}\n"
            f"stdout={result.stdout}\nstderr={result.stderr}"
        )
    return result


def kubectl(*args, check=False, timeout=180):
    env = os.environ.copy()
    env["KUBECONFIG"] = KUBECONFIG
    return run(["kubectl", *args], check=check, timeout=timeout, env=env)


def get_agent_pods():
    result = kubectl(
        "get",
        "pods",
        "-n",
        NAMESPACE,
        "-l",
        "app=qfense-agent",
        "-o",
        "json",
    )
    if result.returncode != 0:
        return []
    document = json.loads(result.stdout or "{}")
    pods = []
    for item in document.get("items", []):
        status = item.get("status", {})
        if status.get("phase") != "Running":
            continue
        pods.append(
            {
                "name": item["metadata"]["name"],
                "uid": item["metadata"].get("uid"),
                "image": (
                    item.get("spec", {})
                    .get("containers", [{}])[0]
                    .get("image")
                ),
            }
        )
    return pods


def wait_for_no_agent(timeout=90):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not get_agent_pods():
            return True
        time.sleep(1)
    return False


def wait_for_agent(timeout=120):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        pods = get_agent_pods()
        if pods:
            return pods[0]
        time.sleep(1)
    return None


def ensure_bench_image():
    result = kubectl(
        "-n",
        NAMESPACE,
        "get",
        "ds",
        DAEMONSET,
        "-o",
        "jsonpath={.spec.template.spec.containers[0].image}",
    )
    current = (result.stdout or "").strip()
    if current != BENCH_IMAGE:
        kubectl(
            "-n",
            NAMESPACE,
            "set",
            "image",
            f"ds/{DAEMONSET}",
            f"qfense-agent={BENCH_IMAGE}",
            check=True,
        )
        kubectl(
            "-n",
            NAMESPACE,
            "rollout",
            "status",
            f"ds/{DAEMONSET}",
            "--timeout=180s",
            check=True,
        )


def restore_original_image():
    result = kubectl(
        "-n",
        NAMESPACE,
        "get",
        "ds",
        DAEMONSET,
        "-o",
        "jsonpath={.spec.template.spec.containers[0].image}",
    )
    current = (result.stdout or "").strip()
    if current != ORIGINAL_IMAGE:
        kubectl(
            "-n",
            NAMESPACE,
            "set",
            "image",
            f"ds/{DAEMONSET}",
            f"qfense-agent={ORIGINAL_IMAGE}",
        )
        kubectl(
            "-n",
            NAMESPACE,
            "rollout",
            "status",
            f"ds/{DAEMONSET}",
            "--timeout=180s",
        )


def agent_off():
    kubectl(
        "-n",
        NAMESPACE,
        "patch",
        "ds",
        DAEMONSET,
        "--type=merge",
        "-p",
        '{"spec":{"template":{"spec":{"nodeSelector":{"qfense-bench":"off"}}}}}',
    )
    if not wait_for_no_agent():
        raise RuntimeError("QFense agent pod did not disappear")
    time.sleep(1.0)


def agent_on(settle=5.0):
    """Ensure the agent pod is present and attached.

    Returns ``(pod, recreated)``. A running pod is reused without touching the
    DaemonSet, which both avoids needless restarts and means the caller only
    has to wait for library attachment when a pod was actually created.
    """
    existing = get_agent_pods()
    if existing:
        time.sleep(settle)
        return existing[0], False

    kubectl(
        "-n",
        NAMESPACE,
        "patch",
        "ds",
        DAEMONSET,
        "--type=json",
        "-p",
        '[{"op":"remove","path":"/spec/template/spec/nodeSelector"}]',
    )
    kubectl(
        "-n",
        NAMESPACE,
        "rollout",
        "status",
        f"ds/{DAEMONSET}",
        "--timeout=180s",
    )
    pod = wait_for_agent()
    if pod is None:
        raise RuntimeError("QFense agent pod did not become ready")
    time.sleep(settle)
    return pod, True


def wait_agent_attach(pod_name, require_container=False, timeout=45):
    """Wait until the agent has attached the libcrypto it needs.

    The agent pod reports ``Running`` before the loader finishes its first
    library scan and uprobe attach. Running a workload in that window produces
    zero events, so every agent trial waits for an explicit attach record.
    Container workloads additionally need a container-local (``host=0``)
    attachment.
    """
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = kubectl(
            "logs", "-n", NAMESPACE, pod_name, "--tail=200", timeout=30
        )
        text = (result.stdout or "") if result.returncode == 0 else ""
        if "[attach]" in text:
            if not require_container or "host=0" in text:
                return True
        time.sleep(1.0)
    image = kubectl(
        "-n",
        NAMESPACE,
        "get",
        "pod",
        pod_name,
        "-o",
        "jsonpath={.spec.containers[0].image}",
        timeout=30,
    ).stdout
    recent = kubectl(
        "-n", NAMESPACE, "logs", pod_name, "--tail=12", timeout=30
    ).stdout
    print(
        f"[!] attach wait timed out: pod={pod_name} image={image}\n{recent}",
        file=sys.stderr,
        flush=True,
    )
    return False


def wait_container_attach(pod_name, timeout=45):
    """Wait until the agent has attached to a container-local libcrypto.

    The agent scans /proc every few seconds and grants a grace window before
    treating a library as container-local. A container workload started before
    that attachment has no uprobe and produces zero events, so the harness
    waits for an explicit ``host=0`` attach record instead of guessing.
    """
    return wait_agent_attach(pod_name, require_container=True, timeout=timeout)


def agent_loader_pid():
    """Return the host-visible loader PID of the running agent pod.

    The DaemonSet uses ``hostPID: true``, so the loader is visible in the host
    PID namespace. Reading ``/proc`` directly avoids a ``kubectl exec`` round
    trip inside the measurement window. The harness guarantees at most one
    agent pod per trial (it waits for the previous pod to disappear before
    recreating it), so a single ``loader`` process is expected.
    """
    result = subprocess.run(
        ["pgrep", "-x", "loader"], capture_output=True, text=True, timeout=10
    )
    pids = []
    for token in result.stdout.split():
        try:
            pids.append(int(token))
        except ValueError:
            continue
    if not pids:
        return None
    if len(pids) > 1:
        print(
            f"[!] multiple loader processes visible: {pids}; using {pids[0]}",
            file=sys.stderr,
            flush=True,
        )
    return pids[0]


def agent_probe(pod_name=None):
    """Read the loader's CPU ticks and RSS from the host /proc.

    ``pod_name`` is accepted for call-site symmetry; the host PID is used
    because the agent shares the host PID namespace.
    """
    pid = agent_loader_pid()
    if pid is None:
        return {"cpu_ticks": None, "rss_kb": None, "pid": None}
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
        # comm may contain spaces; fields after the last ')' start at field 3.
        rest = stat[stat.rfind(")") + 2 :].split()
        ticks = int(rest[11]) + int(rest[12])
        rss = None
        for line in Path(f"/proc/{pid}/status").read_text().splitlines():
            if line.startswith("VmRSS:"):
                rss = int(line.split()[1])
                break
    except (OSError, ValueError, IndexError):
        return {"cpu_ticks": None, "rss_kb": None, "pid": pid}
    return {"cpu_ticks": ticks, "rss_kb": rss, "pid": pid}


def collect_events(pod_name, start_ns, end_ns, boot_wall, proc_filter):
    since_ns = start_ns - 2_000_000_000
    since = datetime.datetime.fromtimestamp(
        since_ns / 1e9, tz=datetime.timezone.utc
    ).strftime("%Y-%m-%dT%H:%M:%SZ")
    result = kubectl(
        "logs",
        "-n",
        NAMESPACE,
        pod_name,
        "--timestamps=true",
        f"--since-time={since}",
        timeout=180,
    )
    if result.returncode != 0:
        return []
    events = []
    for line in result.stdout.splitlines():
        parts = line.split(" ", 1)
        if len(parts) != 2 or not parts[0].endswith("Z"):
            continue
        try:
            timestamp_ns = parse_rfc3339_ns(parts[0])
        except ValueError:
            continue
        if timestamp_ns < start_ns - 1_000_000_000:
            continue
        if timestamp_ns > end_ns + 8_000_000_000:
            continue
        body = parts[1].strip()
        if not body.startswith("{"):
            continue
        try:
            event = json.loads(body)
        except json.JSONDecodeError:
            continue
        if "event_id" not in event:
            continue
        proc = event.get("proc") or ""
        if proc_filter and proc != proc_filter:
            continue
        monotonic = event.get("timestamp_monotonic_ns")
        latency_ns = None
        if isinstance(monotonic, int) and boot_wall is not None:
            latency_ns = timestamp_ns - (boot_wall + monotonic)
        events.append(
            {
                "event_id": event["event_id"],
                "action": event.get("action"),
                "algo": event.get("algo"),
                "proc": proc,
                "pid": event.get("pid"),
                "cgroup_id": event.get("cgroup_id"),
                "timestamp_monotonic_ns": monotonic,
                "kubelet_ts_ns": timestamp_ns,
                "latency_ns": latency_ns,
            }
        )
    return events


def percentile(values, fraction):
    if not values:
        return None
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    index = (len(ordered) - 1) * fraction
    lower = int(index)
    upper = min(lower + 1, len(ordered) - 1)
    weight = index - lower
    return ordered[lower] * (1 - weight) + ordered[upper] * weight


def run_host(args):
    completed = run([str(BIN), *args], check=True)
    line = [item for item in completed.stdout.splitlines() if item.strip()][-1]
    return json.loads(line)


def run_concurrent(processes, args):
    started = time.perf_counter_ns()
    procs = [subprocess.Popen([str(BIN), *args], stdout=subprocess.PIPE, text=True) for _ in range(processes)]
    results = []
    for process in procs:
        stdout, _ = process.communicate(timeout=180)
        if process.returncode != 0:
            raise RuntimeError(f"concurrent workload failed: {stdout}")
        results.append(json.loads(stdout.strip().splitlines()[-1]))
    finished = time.perf_counter_ns()
    return {
        "label": "concurrent",
        "algo": "rsa",
        "iterations": sum(item["iterations"] for item in results),
        "elapsed_ns": finished - started,
        "cpu_user_s": sum(item["cpu_user_s"] for item in results),
        "cpu_sys_s": sum(item["cpu_sys_s"] for item in results),
        "maxrss_kb": max(item["maxrss_kb"] for item in results),
        "children": results,
    }


def ensure_bench_pod():
    manifest = f"""
apiVersion: v1
kind: Pod
metadata:
  name: {BENCH_POD}
  namespace: {BENCH_NAMESPACE}
spec:
  containers:
  - name: bench
    image: qfense-bench:v1
    imagePullPolicy: Never
    command: ["sleep", "3600"]
"""
    # Recreate the pod so each run starts from a clean container namespace.
    kubectl(
        "delete",
        "pod",
        BENCH_POD,
        "-n",
        BENCH_NAMESPACE,
        "--ignore-not-found=true",
        "--wait=true",
        check=False,
        timeout=120,
    )
    env = os.environ.copy()
    env["KUBECONFIG"] = KUBECONFIG
    applied = subprocess.run(
        ["kubectl", "apply", "-f", "-"],
        input=manifest,
        text=True,
        capture_output=True,
        env=env,
    )
    if applied.returncode != 0:
        raise RuntimeError(f"could not apply bench pod: {applied.stderr}")
    kubectl(
        "wait",
        "--for=condition=Ready",
        f"pod/{BENCH_POD}",
        "-n",
        BENCH_NAMESPACE,
        "--timeout=120s",
        check=True,
    )
    # Keep a libcrypto-mapping process alive in the container. The agent scans
    # /proc every 3 s and attaches to the container library inode; short-lived
    # keygen processes are then covered by that inode-wide attachment.
    kubectl(
        "exec",
        "-n",
        BENCH_NAMESPACE,
        BENCH_POD,
        "--",
        "sh",
        "-c",
        "if [ -f /tmp/holder.pid ] && kill -0 \"$(cat /tmp/holder.pid)\" 2>/dev/null; then exit 0; fi; "
        "nohup /usr/local/bin/bench-workload --algo hold --iterations 3600 "
        "--label holder >/tmp/holder.out 2>&1 & echo $! > /tmp/holder.pid",
        check=False,
    )
    time.sleep(8.0)


def run_container(args):
    result = kubectl(
        "exec",
        "-n",
        BENCH_NAMESPACE,
        BENCH_POD,
        "--",
        "/usr/local/bin/bench-workload",
        *args,
        check=True,
        timeout=180,
    )
    line = [item for item in result.stdout.splitlines() if item.strip()][-1]
    return json.loads(line)


def run_tls(handshakes):
    # A handshake failure is recorded in the result, not treated as a harness
    # crash: the workload reports failures explicitly.
    completed = run(
        [sys.executable, str(TLS_SCRIPT), "--handshakes", str(handshakes)],
        check=False,
        timeout=180,
    )
    lines = [item for item in completed.stdout.splitlines() if item.strip()]
    if not lines:
        raise RuntimeError(
            f"TLS workload produced no result: {completed.stderr}"
        )
    result = json.loads(lines[-1])
    if result.get("failures"):
        print(
            f"    TLS handshake failures: {result['failures']}/{handshakes}",
            flush=True,
        )
    return result


def execute_workload(workload):
    kind = workload["kind"]
    if kind == "host":
        return run_host(workload["args"])
    if kind == "concurrent":
        return run_concurrent(workload["procs"], workload["args"])
    if kind == "container":
        return run_container(workload["args"])
    if kind == "tls":
        return run_tls(workload["handshakes"])
    raise ValueError(f"unknown workload kind: {kind}")


def expected_events(workload):
    return workload.get("expected")


def proc_filter(workload):
    return workload.get("proc_filter", "bench-workload")


def write_csv(path, rows, fieldnames):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            writer.writerow(row)


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--workloads", default=",".join(WORKLOADS))
    parser.add_argument("--trials", type=int, default=10)
    parser.add_argument("--warmups", type=int, default=1)
    parser.add_argument("--seed", type=int, default=20261129)
    parser.add_argument("--out", default=str(RAW))
    parser.add_argument("--settle", type=float, default=5.0)
    parser.add_argument(
        "--skip-setup",
        action="store_true",
        help="do not build/import images or create the container pod",
    )
    args = parser.parse_args(argv)

    workloads = [item.strip() for item in args.workloads.split(",") if item.strip()]
    for name in workloads:
        if name not in WORKLOADS:
            raise SystemExit(f"unknown workload: {name}")

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    rng = random.Random(args.seed)

    if not args.skip_setup:
        ensure_bench_image()
        ensure_bench_pod()

    trial_rows = []
    event_rows = []
    trial_order = 0

    run_metadata = {
        "started_at": datetime.datetime.now(datetime.timezone.utc)
        .isoformat()
        .replace("+00:00", "Z"),
        "seed": args.seed,
        "trials": args.trials,
        "warmups": args.warmups,
        "workloads": workloads,
        "bench_image": BENCH_IMAGE,
        "original_image": ORIGINAL_IMAGE,
        "bench_pod": BENCH_POD,
        "kubeconfig": KUBECONFIG,
        "config": {name: WORKLOADS[name] for name in workloads},
    }

    try:
        for name in workloads:
            workload = WORKLOADS[name]
            print(f"[*] workload {name}")

            # Warm-up one run per mode. Not recorded.
            for warm_mode in ("baseline", "agent"):
                if warm_mode == "agent":
                    pod, recreated = agent_on(settle=args.settle)
                    if recreated and not wait_agent_attach(
                        pod["name"],
                        require_container=workload["kind"] == "container",
                    ):
                        raise RuntimeError(
                            "agent did not attach to the workload library"
                        )
                    probe = agent_probe(pod["name"])
                    print(f"    warm-up agent probe={probe}")
                else:
                    agent_off()
                execute_workload(workload)

            for pair in range(1, args.trials + 1):
                order = ["baseline", "agent"]
                if rng.random() < 0.5:
                    order.reverse()

                for position, mode in enumerate(order, start=1):
                    trial_order += 1
                    pod = None
                    if mode == "agent":
                        pod, recreated = agent_on(settle=args.settle)
                        if recreated and not wait_agent_attach(
                            pod["name"],
                            require_container=workload["kind"] == "container",
                        ):
                            raise RuntimeError(
                                "agent did not attach to the workload library"
                            )
                    else:
                        agent_off()

                    probe_before = (
                        agent_probe(pod["name"])
                        if pod
                        else {"cpu_ticks": None, "rss_kb": None}
                    )
                    boot_before = boot_wall_ns()
                    started = now_ns()
                    result = execute_workload(workload)
                    finished = now_ns()
                    boot_after = boot_wall_ns()
                    probe_after = (
                        agent_probe(pod["name"])
                        if pod
                        else {"cpu_ticks": None, "rss_kb": None}
                    )

                    events = []
                    if pod is not None:
                        time.sleep(3.0)
                        events = collect_events(
                            pod["name"],
                            started,
                            finished,
                            (boot_before + boot_after) // 2,
                            proc_filter(workload),
                        )
                        expected_for_retry = expected_events(workload)
                        if (
                            expected_for_retry is not None
                            and len(events) < expected_for_retry
                        ):
                            # Kubelet log delivery can lag behind stdout. A
                            # second sweep after a pause separates delivery lag
                            # from genuine ring-buffer loss.
                            time.sleep(3.0)
                            more = collect_events(
                                pod["name"],
                                started,
                                finished,
                                (boot_before + boot_after) // 2,
                                proc_filter(workload),
                            )
                            by_id = {event["event_id"]: event for event in events}
                            for event in more:
                                by_id.setdefault(event["event_id"], event)
                            events = list(by_id.values())

                    elapsed_ns = result.get("elapsed_ns") or (finished - started)
                    elapsed_s = elapsed_ns / 1e9
                    expected = expected_events(workload)
                    observed = len(events)
                    loss = None
                    loss_rate = None
                    if mode == "agent" and expected is not None:
                        # Baseline has no instrumentation, so coverage and loss
                        # are undefined rather than 100%.
                        loss = max(expected - observed, 0)
                        loss_rate = (loss / expected) if expected else 0.0

                    latencies_ms = [
                        event["latency_ns"] / 1e6
                        for event in events
                        if event["latency_ns"] is not None
                    ]
                    actions = {}
                    for event in events:
                        actions[event["action"]] = actions.get(event["action"], 0) + 1

                    agent_cpu_s = None
                    agent_rss_kb = probe_after.get("rss_kb")
                    agent_pid_before = probe_before.get("pid")
                    agent_pid_after = probe_after.get("pid")
                    if (
                        probe_before.get("cpu_ticks") is not None
                        and probe_after.get("cpu_ticks") is not None
                        and (
                            agent_pid_before is None
                            or agent_pid_after is None
                            or agent_pid_before == agent_pid_after
                        )
                    ):
                        agent_cpu_s = (
                            probe_after["cpu_ticks"] - probe_before["cpu_ticks"]
                        ) / CLK_TCK

                    row = {
                        "trial_order": trial_order,
                        "workload": name,
                        "mode": mode,
                        "pair": pair,
                        "position_in_pair": position,
                        "elapsed_ns": elapsed_ns,
                        "elapsed_s": round(elapsed_s, 9),
                        "cpu_user_s": round(result.get("cpu_user_s") or 0.0, 6),
                        "cpu_sys_s": round(result.get("cpu_sys_s") or 0.0, 6),
                        "maxrss_kb": result.get("maxrss_kb"),
                        "failures": result.get("failures"),
                        "agent_cpu_s": round(agent_cpu_s, 6)
                        if agent_cpu_s is not None
                        else None,
                        "agent_rss_kb": agent_rss_kb,
                        "agent_pid_before": agent_pid_before,
                        "agent_pid_after": agent_pid_after,
                        "expected_events": expected,
                        "observed_events": observed,
                        "event_loss": loss,
                        "event_loss_rate": round(loss_rate, 6)
                        if loss_rate is not None
                        else None,
                        "event_throughput_per_s": round(observed / elapsed_s, 3)
                        if elapsed_s and mode == "agent"
                        else None,
                        "event_latency_p50_ms": round(percentile(latencies_ms, 0.50), 4)
                        if latencies_ms
                        else None,
                        "event_latency_p95_ms": round(percentile(latencies_ms, 0.95), 4)
                        if latencies_ms
                        else None,
                        "event_latency_p99_ms": round(percentile(latencies_ms, 0.99), 4)
                        if latencies_ms
                        else None,
                        "event_latency_max_ms": round(max(latencies_ms), 4)
                        if latencies_ms
                        else None,
                        "negative_latencies": sum(1 for value in latencies_ms if value < 0),
                        "actions": json.dumps(actions, sort_keys=True),
                        "boot_wall_ns": (boot_before + boot_after) // 2,
                        "started_at": datetime.datetime.fromtimestamp(
                            started / 1e9, tz=datetime.timezone.utc
                        ).isoformat(),
                        "pod": pod["name"] if pod else None,
                    }
                    trial_rows.append(row)
                    print(
                        f"    trial {trial_order:3d} {name:18s} {mode:8s} "
                        f"elapsed={elapsed_s:8.4f}s events={observed}"
                    )

                    for event in events:
                        event_rows.append(
                            {
                                "trial_order": trial_order,
                                "workload": name,
                                "mode": mode,
                                "event_id": event["event_id"],
                                "action": event["action"],
                                "algo": event["algo"],
                                "proc": event["proc"],
                                "pid": event["pid"],
                                "cgroup_id": event["cgroup_id"],
                                "kubelet_ts_ns": event["kubelet_ts_ns"],
                                "timestamp_monotonic_ns": event[
                                    "timestamp_monotonic_ns"
                                ],
                                "latency_ns": event["latency_ns"],
                            }
                        )

    finally:
        # Always try to put the node back into the original deployment state.
        try:
            agent_on(settle=2.0)
        except Exception as exc:  # pragma: no cover - best effort
            print(f"[!] could not restart agent: {exc}", file=sys.stderr)
        try:
            restore_original_image()
        except Exception as exc:  # pragma: no cover - best effort
            print(f"[!] could not restore image: {exc}", file=sys.stderr)

    trial_fields = [
        "trial_order",
        "workload",
        "mode",
        "pair",
        "position_in_pair",
        "elapsed_ns",
        "elapsed_s",
        "cpu_user_s",
        "cpu_sys_s",
        "maxrss_kb",
        "failures",
        "agent_cpu_s",
        "agent_rss_kb",
        "agent_pid_before",
        "agent_pid_after",
        "expected_events",
        "observed_events",
        "event_loss",
        "event_loss_rate",
        "event_throughput_per_s",
        "event_latency_p50_ms",
        "event_latency_p95_ms",
        "event_latency_p99_ms",
        "event_latency_max_ms",
        "negative_latencies",
        "actions",
        "boot_wall_ns",
        "started_at",
        "pod",
    ]
    event_fields = [
        "trial_order",
        "workload",
        "mode",
        "event_id",
        "action",
        "algo",
        "proc",
        "pid",
        "cgroup_id",
        "kubelet_ts_ns",
        "timestamp_monotonic_ns",
        "latency_ns",
    ]
    write_csv(out_dir / "trials.csv", trial_rows, trial_fields)
    write_csv(out_dir / "event_latencies.csv", event_rows, event_fields)
    run_metadata["finished_at"] = (
        datetime.datetime.now(datetime.timezone.utc)
        .isoformat()
        .replace("+00:00", "Z")
    )
    (out_dir / "run.json").write_text(
        json.dumps(run_metadata, indent=2) + "\n", encoding="utf-8"
    )
    print(f"wrote {out_dir / 'trials.csv'}")
    print(f"wrote {out_dir / 'event_latencies.csv'}")
    print(f"wrote {out_dir / 'run.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
