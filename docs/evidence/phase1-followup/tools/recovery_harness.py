#!/usr/bin/env python3
"""Controlled live recovery harness for GAP 2 (Option A).

Runs against the local K3s DaemonSet and exercises the per-pod/container
checkpointed log replay implemented in ``bridge.py``:

  normal streaming, bridge restart with checkpoint overlap, kubectl stream
  interruption, collector downtime with spooling, container restart
  (``--previous`` replay), pod recreation, duplicate replay, and a bounded
  spool experiment.

The harness only mutates the QFense test workload (the DaemonSet it restarts
is the same one the bridge follows). It never pushes images, changes tags, or
touches git. Raw artifacts are written under /tmp/opencode/qfense-gap2.
"""
import datetime as dt
import ast
import json
import os
import re
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

REPO = "/home/abdullah/QFense-eBPF-Agent"
BASE = "/tmp/opencode/qfense-gap2"
DB = os.path.join(BASE, "qfense.db")
SPOOL = os.path.join(BASE, "spool")
LIMIT_SPOOL = os.path.join(BASE, "spool-limit")
CHECKPOINTS = os.path.join(BASE, "checkpoints")
LOG = os.path.join(BASE, "logs")
REPORT = os.path.join(BASE, "report.json")
DASH_PORT = 5017
KUBECONFIG = "/home/abdullah/.kube/config"
NAMESPACE = "kube-system"
SELECTOR = "app=qfense-agent"

os.makedirs(BASE, exist_ok=True)
os.makedirs(LOG, exist_ok=True)


def utcnow():
    return dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z")


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def kube(*args):
    return run(
        ["kubectl", "-n", NAMESPACE, *args],
        env={**os.environ, "KUBECONFIG": KUBECONFIG},
    )


def http_ok(url, timeout=1):
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            return resp.status == 200
    except Exception:
        return False


class Dashboard:
    def __init__(self):
        self.proc = None
        self.log = open(os.path.join(LOG, "dashboard.log"), "a")

    def start(self):
        env = {**os.environ, "QFENSE_DB": DB}
        code = (
            "import web_dashboard as w; w.init_db(); "
            f"w.app.run(host='127.0.0.1', port={DASH_PORT}, threaded=True)"
        )
        self.proc = subprocess.Popen(
            [sys.executable, "-c", code],
            cwd=REPO,
            env=env,
            stdout=self.log,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        for _ in range(150):
            if http_ok(f"http://127.0.0.1:{DASH_PORT}/api/v1/events"):
                return
            time.sleep(0.1)
        raise RuntimeError("dashboard did not start")

    def stop(self):
        if self.proc and self.proc.poll() is None:
            try:
                os.killpg(self.proc.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(self.proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                self.proc.wait(timeout=5)


class Bridge:
    def __init__(self):
        self.proc = None
        self.log_path = os.path.join(LOG, "bridge.log")
        self.log = open(self.log_path, "a")
        self.summaries = []

    def command(self):
        return [
            sys.executable,
            "bridge.py",
            "--kubeconfig",
            KUBECONFIG,
            "--dashboard-url",
            f"http://127.0.0.1:{DASH_PORT}/api/v1/ingest",
            "--spool-dir",
            SPOOL,
            "--checkpoint-dir",
            CHECKPOINTS,
            "--pod-discovery-interval",
            "2",
            "--overlap-seconds",
            "10",
            "--checkpoint-persist-interval",
            "1",
            "--spool-flush-interval",
            "1",
            "--reconnect-delay",
            "0.5",
            "--reconnect-delay-max",
            "4",
            "--max-retries",
            "1",
            "--retry-backoff",
            "0.2",
            "--retry-backoff-max",
            "1",
            "--http-timeout",
            "2",
            "--kubectl-timeout",
            "15",
            "--recovery-timeout",
            "10",
            "--previous-log-attempts",
            "3",
            "--previous-log-retry-delay",
            "1",
        ]

    def start(self):
        before = os.path.getsize(self.log_path) if os.path.exists(self.log_path) else 0
        self.proc = subprocess.Popen(
            self.command(),
            cwd=REPO,
            stdout=self.log,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        for _ in range(150):
            text = self.read_log()[before:]
            if "Per-pod recovery:" in text:
                return
            if self.proc.poll() is not None:
                raise RuntimeError("bridge exited during startup: " + text[-2000:])
            time.sleep(0.1)
        raise RuntimeError("bridge did not report per-pod recovery")

    def stop(self):
        if not self.proc or self.proc.poll() is not None:
            return
        try:
            os.killpg(self.proc.pid, signal.SIGINT)
        except ProcessLookupError:
            pass
        try:
            self.proc.wait(timeout=20)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(self.proc.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                self.proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(self.proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                self.proc.wait(timeout=5)
        summary = self.last_summary()
        if summary is not None:
            self.summaries.append(summary)

    def read_log(self):
        return open(self.log_path, errors="replace").read()

    def last_summary(self):
        text = self.read_log()
        matches = re.findall(r"\[\*\] Recovery summary: (\{.*\})", text)
        if not matches:
            return None
        try:
            return ast.literal_eval(matches[-1])
        except (ValueError, SyntaxError):
            return None

    def child_kubectl(self):
        # kubectl here is a symlink to the k3s Go binary, which rewrites its
        # argv. Match on the process name instead of the command line.
        data = run(["ps", "-eo", "pid=,ppid=,comm="]).stdout
        found = []
        for line in data.splitlines():
            parts = line.strip().split()
            if len(parts) != 3:
                continue
            pid, ppid, comm = parts
            if comm in ("kubectl", "k3s") and int(ppid) == self.proc.pid:
                found.append(int(pid))
        return found

    def replay_lines(self):
        return re.findall(
            r"\[\*\] (Replaying|Recovering previous container logs|"
            r"Draining previous container logs).*",
            self.read_log(),
        )

    def spool_count(self):
        try:
            return len([n for n in os.listdir(SPOOL) if n.endswith(".json")])
        except OSError:
            return -1

    def checkpoint_files(self):
        try:
            return sorted(
                os.path.join(CHECKPOINTS, name)
                for name in os.listdir(CHECKPOINTS)
                if name.startswith("checkpoint-") and name.endswith(".json")
            )
        except OSError:
            return []

    def checkpoints(self):
        values = []
        for path in self.checkpoint_files():
            try:
                values.append(json.load(open(path)))
            except (OSError, json.JSONDecodeError):
                pass
        return sorted(
            values,
            key=lambda item: item.get("updated_at") or "",
        )

    def gap_records(self):
        path = os.path.join(CHECKPOINTS, "recovery-gaps.jsonl")
        if not os.path.exists(path):
            return []
        records = []
        for line in open(path, encoding="utf-8"):
            line = line.strip()
            if line:
                try:
                    records.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
        return records


def produce(label, count=1, algo="RSA", bits=2048):
    """Generate real host OpenSSL events; returns phase start/end UTC."""
    start = utcnow()
    for index in range(count):
        out = os.path.join(BASE, f"key-{label}-{index}.pem")
        cmd = ["openssl", "genpkey", "-algorithm", algo]
        if algo == "RSA":
            cmd += ["-pkeyopt", f"rsa_keygen_bits:{bits}"]
        cmd += ["-out", out]
        proc = run(cmd)
        if proc.returncode != 0:
            raise RuntimeError(f"openssl failed: {proc.stderr}")
    return start, utcnow()


def agent_pods():
    proc = kube("get", "pods", "-l", SELECTOR, "-o", "json")
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr)
    return [
        {
            "name": item["metadata"]["name"],
            "uid": item["metadata"]["uid"],
            "created": item["metadata"]["creationTimestamp"],
            "containers": item["status"].get("containerStatuses", []),
        }
        for item in json.loads(proc.stdout)["items"]
    ]


def parse_ts(value):
    if not value:
        return None
    value = re.sub(r"(\.\d{6})\d+", r"\1", value)
    if value.endswith("Z"):
        value = value[:-1] + "+00:00"
    try:
        return dt.datetime.fromisoformat(value)
    except ValueError:
        return None


def pod_logs(pods=None, since=None):
    """Return [(kube_timestamp, event_dict)] for schema v1 events.

    Reads the current container and, when available, the previous container so
    events produced just before a restart are not lost from the comparison.
    """
    pods = pods if pods is not None else agent_pods()
    events = []
    seen = set()
    for pod in pods:
        for previous in (False, True):
            cmd = ["logs", pod["name"], "--timestamps=true", "--tail=-1"]
            if since:
                cmd.append(f"--since-time={since}")
            if previous:
                cmd.append("--previous")
            proc = kube(*cmd)
            if proc.returncode != 0:
                continue
            for line in proc.stdout.splitlines():
                match = re.match(r"(\S+)\s+(\{.*)$", line)
                if not match:
                    continue
                ts, payload = match.group(1), match.group(2)
                try:
                    event = json.loads(payload)
                except json.JSONDecodeError:
                    continue
                event_id = event.get("event_id")
                if event.get("schema_version") != "1.0" or not event_id:
                    continue
                if event_id in seen:
                    continue
                seen.add(event_id)
                events.append((ts, event))
    return events


def db_rows():
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    rows = [
        dict(row)
        for row in conn.execute(
            "SELECT event_id, timestamp_monotonic_ns, cgroup_id, container_id, "
            "action, algorithm, observed_at FROM events"
        )
    ]
    conn.close()
    return rows


def db_id_set():
    return {row["event_id"] for row in db_rows()}


def wait_for_ids(ids, timeout=30.0):
    if not ids:
        return 0.0
    started = time.monotonic()
    while time.monotonic() - started < timeout:
        if ids <= db_id_set():
            return round(time.monotonic() - started, 3)
        time.sleep(0.2)
    return None


def phase_ids(since, pods=None):
    return {event["event_id"] for _, event in pod_logs(pods, since)}


def wait_for_container_restart(pod_name, old_id, old_restarts, timeout=120):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        proc = kube("get", "pod", pod_name, "-o", "json")
        if proc.returncode == 0:
            item = json.loads(proc.stdout)
            for status in item["status"].get("containerStatuses", []):
                identity = status.get("containerID", "")
                restarts = status.get("restartCount", 0)
                running = "running" in (status.get("state") or {})
                if identity and identity != old_id and restarts > old_restarts:
                    if running:
                        return {
                            "container_id": identity.split("://")[-1],
                            "raw_container_id": identity,
                            "restart_count": restarts,
                            "uid": item["metadata"]["uid"],
                            "name": item["metadata"]["name"],
                        }
        time.sleep(2)
    return None


def container_loader_pid(pod_name, container_name):
    """Find the loader PID inside the agent container.

    The DaemonSet sets hostPID: true, so PID 1 inside the container is the
    host init, not the loader. Signal the real loader process instead of a
    hard-coded PID.
    """
    script = (
        'for d in /proc/[0-9]*; do '
        '[ -r "$d/cmdline" ] || continue; '
        'set -- $(tr "\\0" " " < "$d/cmdline" 2>/dev/null); '
        'if [ "$1" = "./loader" ] || [ "$1" = "/app/loader" ]; then '
        'echo "${d#/proc/}"; exit 0; fi; done; exit 1'
    )
    proc = kube(
        "exec", pod_name, "-c", container_name, "--", "/bin/sh", "-c", script
    )
    if proc.returncode != 0:
        return None
    pids = [line.strip() for line in proc.stdout.splitlines() if line.strip().isdigit()]
    return int(pids[0]) if pids else None


def wait_for_new_pod(old_uids, timeout=180):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        pods = agent_pods()
        ready = []
        for pod in pods:
            if pod["uid"] in old_uids:
                continue
            statuses = pod.get("containers") or []
            if statuses and all(s.get("ready") for s in statuses):
                ready.append(pod)
        if ready:
            return ready
        time.sleep(3)
    return []


def main():
    global_start = utcnow()
    shutil.rmtree(SPOOL, ignore_errors=True)
    shutil.rmtree(LIMIT_SPOOL, ignore_errors=True)
    shutil.rmtree(CHECKPOINTS, ignore_errors=True)
    for name in ("dashboard.log", "bridge.log"):
        try:
            os.unlink(os.path.join(LOG, name))
        except FileNotFoundError:
            pass
    for path in (DB, os.path.join(BASE, "producer-snapshot.json")):
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass

    dash = Dashboard()
    bridge = Bridge()
    dash.start()
    bridge.start()
    time.sleep(2)

    phases = []
    producer_events = {}
    spool_peak = [0]
    stop_sampler = threading.Event()

    def snapshot(since=None):
        for ts, event in pod_logs(agent_pods(), since or global_start):
            producer_events.setdefault(event["event_id"], {"ts": ts, "event": event})

    def sample_spool():
        while not stop_sampler.is_set():
            spool_peak[0] = max(spool_peak[0], bridge.spool_count())
            time.sleep(0.2)

    sampler = threading.Thread(target=sample_spool, daemon=True)
    sampler.start()

    def record(name, start, end, **extra):
        phases.append(
            {
                "name": name,
                "start": start,
                "end": end,
                "checkpoints": len(bridge.checkpoints()),
                "gaps": len(bridge.gap_records()),
                "db_rows": len(db_rows()),
                **extra,
            }
        )

    # ------------------------------------------------------------------
    # 1. Normal streaming.
    # ------------------------------------------------------------------
    s, e = produce("normal", 2)
    ids = phase_ids(s)
    snapshot(s)
    record(
        "normal",
        s,
        e,
        producer_ids=len(ids),
        recovery_seconds=wait_for_ids(ids, 30),
        spool=bridge.spool_count(),
        bridge_alive=bridge.proc.poll() is None,
    )

    # ------------------------------------------------------------------
    # 2. Bridge restart: checkpoint resumes with overlap; down-window events
    #    are recovered from kubelet logs and replayed.
    # ------------------------------------------------------------------
    before = bridge.checkpoints()
    bridge.stop()
    closed = bridge.checkpoints()
    s, e = produce("bridge-down", 2)
    bridge.start()
    time.sleep(3)
    replay_lines = bridge.replay_lines()
    ids = phase_ids(s)
    snapshot(s)
    record(
        "bridge_restart",
        s,
        e,
        producer_ids=len(ids),
        recovery_seconds=wait_for_ids(ids, 40),
        checkpoints_before=len(before),
        checkpoints_after_restart=len(closed),
        replay_lines=replay_lines[-4:],
        stop_summary=bridge.summaries[-1] if bridge.summaries else None,
        bridge_alive=bridge.proc.poll() is None,
    )

    # ------------------------------------------------------------------
    # 3. Kubectl stream interruption: SIGKILL the follow child.
    # ------------------------------------------------------------------
    children = bridge.child_kubectl()
    killed = []
    for pid in children:
        try:
            os.kill(pid, signal.SIGKILL)
            killed.append(pid)
        except ProcessLookupError:
            pass
    if not killed:
        raise RuntimeError("no kubectl follow child found to interrupt")
    s, e = produce("after-kubectl-kill", 2)
    ids = phase_ids(s)
    snapshot(s)
    record(
        "kubectl_kill",
        s,
        e,
        killed=killed,
        producer_ids=len(ids),
        recovery_seconds=wait_for_ids(ids, 40),
        bridge_alive=bridge.proc.poll() is None,
        follow_child_after=bridge.child_kubectl(),
        replay_lines=bridge.replay_lines()[-4:],
    )

    # ------------------------------------------------------------------
    # 4. Collector downtime: events are spooled and flushed after recovery.
    # ------------------------------------------------------------------
    dash.stop()
    s, e = produce("dashboard-down", 3)
    time.sleep(3)
    during = bridge.spool_count()
    dash.start()
    ids = phase_ids(s)
    snapshot(s)
    wait = wait_for_ids(ids, 40)
    time.sleep(2)
    record(
        "collector_downtime",
        s,
        e,
        producer_ids=len(ids),
        recovery_seconds=wait,
        spool_during=during,
        spool_after=bridge.spool_count(),
        peak_spool=spool_peak[0],
    )

    # ------------------------------------------------------------------
    # 5. Container restart inside the same pod: old worker final-drains,
    #    the new worker replays the previous container log, and the new
    #    container becomes the active checkpoint.
    # ------------------------------------------------------------------
    pods = agent_pods()
    pod = pods[0]
    status = pod["containers"][0]
    old_id = status.get("containerID", "")
    old_restarts = status.get("restartCount", 0)
    s0, e0 = produce("pre-container-restart", 1)
    pre_ids = phase_ids(s0)
    snapshot(s0)
    pre_recovery = wait_for_ids(pre_ids, 30)
    loader = container_loader_pid(pod["name"], status["name"])
    if loader is None:
        raise RuntimeError("could not locate the loader PID in the agent container")
    exec_result = kube(
        "exec",
        pod["name"],
        "-c",
        status["name"],
        "--",
        "/bin/sh",
        "-c",
        f"kill -TERM {loader}",
    )
    restarted = wait_for_container_restart(
        pod["name"], old_id, old_restarts, timeout=150
    )
    if restarted is None:
        raise RuntimeError("container did not restart after SIGTERM to the loader")
    time.sleep(2)
    s, e = produce("after-container-restart", 2)
    ids = phase_ids(s)
    snapshot(s)
    record(
        "container_restart",
        s,
        e,
        pod=pod["name"],
        pod_uid=pod["uid"],
        loader_pid=loader,
        old_container_id=old_id.split("://")[-1],
        new_container_id=(restarted or {}).get("container_id"),
        new_restart_count=(restarted or {}).get("restart_count"),
        exec_returncode=exec_result.returncode,
        pre_restart_producer_ids=len(pre_ids),
        pre_restart_recovery_seconds=pre_recovery,
        producer_ids=len(ids),
        recovery_seconds=wait_for_ids(ids, 45),
        checkpoints=bridge.checkpoints(),
        gap_records=bridge.gap_records(),
        previous_replay_lines=[
            line for line in bridge.replay_lines() if "previous" in line
        ][-3:],
    )

    # ------------------------------------------------------------------
    # 6. Pod recreation: a new pod UID gets its own checkpoint, and the old
    #    UID is closed after a bounded final drain.
    # ------------------------------------------------------------------
    pods = agent_pods()
    old_uids = {p["uid"] for p in pods}
    s0, e0 = produce("pre-pod-recreate", 1)
    pre_ids = phase_ids(s0)
    snapshot(s0)
    pre_recovery = wait_for_ids(pre_ids, 30)
    rollout = kube("rollout", "restart", "ds/qfense-agent")
    new_pods = wait_for_new_pod(old_uids, timeout=180)
    new_pod = new_pods[0] if new_pods else None
    time.sleep(4)
    s, e = produce("after-pod-recreate", 2)
    ids = phase_ids(s, new_pods) if new_pods else set()
    snapshot(s)
    record(
        "pod_recreation",
        s,
        e,
        rollout_returncode=rollout.returncode,
        old_pod_uids=sorted(old_uids),
        new_pod_name=(new_pod or {}).get("name"),
        new_pod_uid=(new_pod or {}).get("uid"),
        pre_recreate_producer_ids=len(pre_ids),
        pre_recreate_recovery_seconds=pre_recovery,
        producer_ids=len(ids),
        recovery_seconds=wait_for_ids(ids, 45) if ids else None,
        checkpoints=bridge.checkpoints(),
        gap_records=bridge.gap_records(),
        bridge_alive=bridge.proc.poll() is None,
    )

    # ------------------------------------------------------------------
    # 7. Duplicate replay: feed already-ingested events through --log-file.
    # ------------------------------------------------------------------
    snapshot()
    bridge.stop()
    db_ids_before = db_id_set()
    rows_before = len(db_rows())
    replay_events = [
        entry["event"]
        for event_id, entry in producer_events.items()
        if event_id in db_ids_before
    ]
    replay_path = os.path.join(BASE, "replay.jsonl")
    with open(replay_path, "w", encoding="utf-8") as handle:
        for event in replay_events:
            handle.write(json.dumps(event) + "\n")
    replay = run(
        [
            sys.executable,
            "bridge.py",
            "--log-file",
            replay_path,
            "--dashboard-url",
            f"http://127.0.0.1:{DASH_PORT}/api/v1/ingest",
            "--no-spool",
            "--max-retries",
            "1",
        ],
        cwd=REPO,
    )
    rows_after = len(db_rows())
    duplicate_count = 0
    match = re.search(r"'duplicates':\s*(\d+)", replay.stderr)
    if match:
        duplicate_count = int(match.group(1))
    record(
        "duplicate_replay",
        utcnow(),
        utcnow(),
        replayed=len(replay_events),
        rows_before=rows_before,
        rows_after=rows_after,
        duplicates=duplicate_count,
        replay_returncode=replay.returncode,
        replay_stderr=replay.stderr[-1500:],
    )

    # ------------------------------------------------------------------
    # 8. Bounded spool under collector outage and recovery after flush.
    # ------------------------------------------------------------------
    dash.stop()
    s, e = produce("spool-limit", 3)
    limit_events = pod_logs(agent_pods(), s)
    limit_ids = {event["event_id"] for _, event in limit_events}
    limit_path = os.path.join(BASE, "spool-limit.jsonl")
    with open(limit_path, "w", encoding="utf-8") as handle:
        for _, event in limit_events:
            handle.write(json.dumps(event) + "\n")
    if os.path.isdir(LIMIT_SPOOL):
        shutil.rmtree(LIMIT_SPOOL)
    limit_replay = run(
        [
            sys.executable,
            "bridge.py",
            "--log-file",
            limit_path,
            "--dashboard-url",
            f"http://127.0.0.1:{DASH_PORT}/api/v1/ingest",
            "--spool-dir",
            LIMIT_SPOOL,
            "--spool-max-events",
            "2",
            "--max-retries",
            "0",
            "--http-timeout",
            "1",
        ],
        cwd=REPO,
    )
    limit_during = (
        len([n for n in os.listdir(LIMIT_SPOOL) if n.endswith(".json")])
        if os.path.isdir(LIMIT_SPOOL)
        else 0
    )
    dash.start()
    limit_flush = run(
        [
            sys.executable,
            "bridge.py",
            "--log-file",
            "/dev/null",
            "--dashboard-url",
            f"http://127.0.0.1:{DASH_PORT}/api/v1/ingest",
            "--spool-dir",
            LIMIT_SPOOL,
            "--max-retries",
            "1",
            "--retry-backoff",
            "0.05",
            "--http-timeout",
            "1",
        ],
        cwd=REPO,
    )
    limit_after = (
        len([n for n in os.listdir(LIMIT_SPOOL) if n.endswith(".json")])
        if os.path.isdir(LIMIT_SPOOL)
        else 0
    )
    limit_recovered = len(limit_ids & db_id_set())
    record(
        "spool_limit",
        s,
        e,
        producer_events=len(limit_ids),
        spool_during=limit_during,
        spool_after=limit_after,
        recovered=limit_recovered,
        missing=sorted(limit_ids - db_id_set()),
        replay_stderr=limit_replay.stderr[-1200:],
        flush_stderr=limit_flush.stderr[-1200:],
    )

    # ------------------------------------------------------------------
    # Final comparison.
    # ------------------------------------------------------------------
    bridge.stop()
    dash.stop()

    stop_sampler.set()
    sampler.join(timeout=2)

    rows = db_rows()
    db_ids = {row["event_id"] for row in rows}
    db_duplicates = len(rows) - len(db_ids)
    producer_ids = set(producer_events)
    missing = sorted(producer_ids - db_ids)
    extra = sorted(db_ids - producer_ids)

    # Phase membership by kubelet wall clock.
    for phase in phases:
        pstart, pend = parse_ts(phase["start"]), parse_ts(phase["end"])
        phase_ids_set = set()
        if pstart and pend:
            for event_id, entry in producer_events.items():
                ts = parse_ts(entry["ts"])
                if ts and pstart <= ts <= pend:
                    phase_ids_set.add(event_id)
        phase["window_producer_ids"] = len(phase_ids_set)
        phase["window_in_db"] = len(phase_ids_set & db_ids)
        phase["window_missing"] = sorted(phase_ids_set - db_ids)
        phase["gap_kinds"] = _gap_kinds(phase.get("gap_records", []))

    report = {
        "started_at": global_start,
        "finished_at": utcnow(),
        "phases": phases,
        "producer_events": len(producer_ids),
        "db_rows": len(rows),
        "db_unique_ids": len(db_ids),
        "db_duplicate_rows": db_duplicates,
        "producer_missing_in_db": missing,
        "db_only_ids": extra,
        "stop_summaries": bridge.summaries,
        "final_checkpoints": bridge.checkpoints(),
        "final_gap_records": bridge.gap_records(),
        "peak_spool": spool_peak[0],
    }
    with open(REPORT, "w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2, default=str)
    print(json.dumps(report, indent=2, default=str))
    return 0 if not missing else 1


def _gap_kinds(records):
    kinds = {}
    for record in records or []:
        kind = record.get("kind", "unknown")
        kinds[kind] = kinds.get(kind, 0) + 1
    return kinds


if __name__ == "__main__":
    sys.exit(main())
