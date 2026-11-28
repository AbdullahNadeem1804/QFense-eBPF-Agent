#!/usr/bin/env python3
"""Controlled live fault-injection harness for the QFense log bridge.

Runs against the local K3s DaemonSet. It generates real OpenSSL host events,
interrupts the bridge/collector/agent in bounded ways, and compares producer
event IDs (kubelet log lines) with ingested DB event IDs.
"""
import datetime as dt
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
BASE = "/tmp/opencode/qfense-followup/faults"
DB = os.path.join(BASE, "qfense.db")
SPOOL = os.path.join(BASE, "spool")
LOG = os.path.join(BASE, "logs")
DASH_PORT = 5015
PROXY_PORT = 5016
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
    return run(["kubectl", "-n", NAMESPACE, *args], env={**os.environ, "KUBECONFIG": KUBECONFIG})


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
            [sys.executable, "-c", code], cwd=REPO, env=env,
            stdout=self.log, stderr=subprocess.STDOUT, start_new_session=True,
        )
        for _ in range(100):
            if http_ok(f"http://127.0.0.1:{DASH_PORT}/api/v1/events"):
                return
            time.sleep(0.1)
        raise RuntimeError("dashboard did not start")

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)

    def restart(self):
        self.stop()
        self.start()


class Proxy:
    """Minimal TCP proxy so API connectivity can be interrupted without iptables."""

    def __init__(self):
        self.sock = None
        self.thread = None
        self.stop_event = threading.Event()
        self.conns = set()
        self.conns_lock = threading.Lock()

    def start(self):
        self.stop_event.clear()
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", PROXY_PORT))
        self.sock.listen(50)
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        self.sock.settimeout(0.5)
        while not self.stop_event.is_set():
            try:
                client, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(client,), daemon=True).start()

    def _handle(self, client):
        try:
            upstream = socket.create_connection(("127.0.0.1", DASH_PORT), timeout=2)
        except OSError:
            client.close()
            return
        with self.conns_lock:
            self.conns.add(client)
            self.conns.add(upstream)
        def pump(src, dst):
            try:
                while True:
                    data = src.recv(65536)
                    if not data:
                        break
                    dst.sendall(data)
            except OSError:
                pass
            finally:
                try:
                    dst.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
        t = threading.Thread(target=pump, args=(upstream, client), daemon=True)
        t.start()
        pump(client, upstream)
        t.join(timeout=2)
        client.close()
        upstream.close()
        with self.conns_lock:
            self.conns.discard(client)
            self.conns.discard(upstream)

    def stop(self):
        self.stop_event.set()
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass
        with self.conns_lock:
            for sock in list(self.conns):
                try:
                    sock.close()
                except OSError:
                    pass
            self.conns.clear()
        if self.thread:
            self.thread.join(timeout=2)


class Bridge:
    def __init__(self, spool=SPOOL, max_events=10000, url=None, log_name="bridge.log"):
        self.spool = spool
        self.max_events = max_events
        self.url = url or f"http://127.0.0.1:{PROXY_PORT}/api/v1/ingest"
        self.proc = None
        self.log_path = os.path.join(LOG, log_name)
        self.log = open(self.log_path, "a")

    def start(self):
        os.makedirs(self.spool, exist_ok=True)
        cmd = [
            sys.executable, "bridge.py",
            "--kubeconfig", KUBECONFIG,
            "--dashboard-url", self.url,
            "--spool-dir", self.spool,
            "--spool-max-events", str(self.max_events),
            "--spool-flush-interval", "1",
            "--reconnect-delay", "1",
            "--reconnect-attempts", "20",
            "--max-retries", "1",
            "--retry-backoff", "0.2",
            "--retry-backoff-max", "1",
            "--http-timeout", "2",
        ]
        self.proc = subprocess.Popen(
            cmd, cwd=REPO, stdout=self.log, stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        for _ in range(100):
            text = open(self.log_path, errors="replace").read()
            if "Kubernetes log access OK" in text:
                return
            if self.proc.poll() is not None:
                raise RuntimeError("bridge exited during startup: " + text[-2000:])
            time.sleep(0.1)
        raise RuntimeError("bridge did not report log access")

    def stop(self):
        if self.proc and self.proc.poll() is None:
            # SIGINT lets follow_kubectl print its final delivery summary.
            try:
                os.killpg(self.proc.pid, signal.SIGINT)
            except ProcessLookupError:
                pass
            try:
                self.proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(self.proc.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                try:
                    self.proc.wait(timeout=4)
                except subprocess.TimeoutExpired:
                    try:
                        os.killpg(self.proc.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    self.proc.wait(timeout=4)

    def kubectl_children(self):
        out = run(["ps", "--ppid", str(self.proc.pid), "-o", "pid=,cmd="]).stdout
        return [line.strip() for line in out.splitlines() if "kubectl" in line]

    def spool_count(self):
        try:
            return len([n for n in os.listdir(self.spool) if n.endswith(".json")])
        except OSError:
            return -1

    def read_log(self):
        return open(self.log_path, errors="replace").read()


def produce(label, count=1, algo="RSA", bits=2048):
    """Generate real host OpenSSL events; returns phase start/end UTC."""
    start = utcnow()
    for i in range(count):
        out = f"/tmp/opencode/qfense-followup/key-{label}-{i}.pem"
        cmd = ["openssl", "genpkey", "-algorithm", algo]
        if algo == "RSA":
            cmd += ["-pkeyopt", f"rsa_keygen_bits:{bits}"]
        cmd += ["-out", out]
        proc = run(cmd)
        if proc.returncode != 0:
            raise RuntimeError(f"openssl failed: {proc.stderr}")
    end = utcnow()
    return start, end


def agent_pods():
    proc = kube("get", "pods", "-l", SELECTOR, "-o", "json")
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr)
    data = json.loads(proc.stdout)
    return [
        {
            "name": item["metadata"]["name"],
            "uid": item["metadata"]["uid"],
            "created": item["metadata"]["creationTimestamp"],
        }
        for item in data["items"]
    ]


def pod_logs(pods, since):
    """Return [(kube_timestamp, event_dict)] for schema v1 events since `since`."""
    events = []
    for pod in pods:
        proc = kube(
            "logs", pod["name"], "--timestamps=true", f"--since-time={since}",
            "--tail=-1",
        )
        if proc.returncode != 0:
            continue
        for line in proc.stdout.splitlines():
            m = re.match(r"(\S+)\s+(\{.*)$", line)
            if not m:
                continue
            ts, payload = m.group(1), m.group(2)
            try:
                event = json.loads(payload)
            except json.JSONDecodeError:
                continue
            if event.get("schema_version") == "1.0" and event.get("event_id"):
                events.append((ts, event))
    return events


def db_rows():
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row
    rows = [dict(r) for r in conn.execute("SELECT event_id, timestamp_monotonic_ns, cgroup_id, container_id, action, algorithm FROM events")]
    conn.close()
    return rows


def db_id_set():
    return {row["event_id"] for row in db_rows()}


def wait_for_ids(ids, timeout=30.0):
    """Return seconds until every id is in the DB, or None on timeout."""
    if not ids:
        return 0.0
    started = time.monotonic()
    while time.monotonic() - started < timeout:
        if ids <= db_id_set():
            return round(time.monotonic() - started, 3)
        time.sleep(0.2)
    return None


def phase_ids_since(since):
    """Producer event ids visible in kubectl logs at/after an RFC3339 time."""
    return {event["event_id"] for _, event in pod_logs(agent_pods(), since)}


def spool_max_seen(path, stop_event):
    seen = 0
    while not stop_event.is_set():
        try:
            n = len([x for x in os.listdir(path) if x.endswith(".json")])
            seen = max(seen, n)
        except OSError:
            pass
        time.sleep(0.2)
    return seen


def main():
    global_start = utcnow()
    shutil.rmtree(SPOOL, ignore_errors=True)
    shutil.rmtree(os.path.join(BASE, "spool-limit"), ignore_errors=True)
    for f in ("dashboard.log", "bridge.log", "bridge-limit.log"):
        try:
            os.unlink(os.path.join(LOG, f))
        except FileNotFoundError:
            pass
    if os.path.exists(DB):
        os.unlink(DB)

    dash = Dashboard()
    proxy = Proxy()
    bridge = Bridge()
    dash.start()
    proxy.start()
    bridge.start()
    time.sleep(2)

    phases = []
    spool_peak = [0]
    stop_sampler = threading.Event()

    def sample_spool():
        while not stop_sampler.is_set():
            spool_peak[0] = max(spool_peak[0], bridge.spool_count())
            time.sleep(0.2)

    sampler = threading.Thread(target=sample_spool, daemon=True)
    sampler.start()

    def record(name, start, end, **extra):
        phases.append({"name": name, "start": start, "end": end, **extra})

    # Phase 1: normal streaming.
    s, e = produce("normal", 2)
    ids = phase_ids_since(s)
    recovery = wait_for_ids(ids, 20)
    record("normal", s, e, spool=bridge.spool_count(),
           recovery_seconds=recovery, producer_ids=len(ids))

    # Phase 2: collector downtime.
    dash.stop()
    s, e = produce("dashboard-down", 3)
    time.sleep(3)
    during = bridge.spool_count()
    dash.start()
    ids = phase_ids_since(s)
    recovery = wait_for_ids(ids, 30)
    record("collector_downtime", s, e, spool_during=during,
           recovery_seconds=recovery, producer_ids=len(ids))

    # Phase 3: kill the kubectl log-stream child.
    children = bridge.kubectl_children()
    killed = []
    for line in children:
        pid = int(line.split()[0])
        try:
            os.kill(pid, signal.SIGKILL)
            killed.append(pid)
        except ProcessLookupError:
            pass
    s, e = produce("after-kubectl-kill", 2)
    ids = phase_ids_since(s)
    recovery = wait_for_ids(ids, 30)
    record("kubectl_kill", s, e, killed=killed,
           bridge_alive=bridge.proc.poll() is None,
           recovery_seconds=recovery, producer_ids=len(ids))

    # Phase 4: temporary API connectivity failure through the proxy.
    proxy.stop()
    s, e = produce("proxy-down", 2)
    time.sleep(3)
    during = bridge.spool_count()
    proxy.start()
    ids = phase_ids_since(s)
    recovery = wait_for_ids(ids, 30)
    record("api_connectivity", s, e, spool_during=during,
           recovery_seconds=recovery, producer_ids=len(ids))

    # Capture producer logs before the old pod disappears so the final
    # producer/DB comparison does not lose pre-restart events.
    pre_restart_events = pod_logs(agent_pods(), global_start)

    # Phase 5: DaemonSet agent restart.
    before_pods = {p["name"] for p in agent_pods()}
    restart = kube("rollout", "restart", "ds/qfense-agent")
    record("daemonset_restart_begin", utcnow(), utcnow(), returncode=restart.returncode)
    deadline = time.monotonic() + 180
    new_pods = []
    while time.monotonic() < deadline:
        pods = agent_pods()
        ready = []
        for p in pods:
            out = kube("get", "pod", p["name"], "-o", "jsonpath={.status.containerStatuses[0].ready}")
            if out.stdout.strip() == "true":
                ready.append(p)
        if ready and any(p["name"] not in before_pods for p in ready):
            new_pods = ready
            break
        time.sleep(3)
    record("daemonset_restart_ready", utcnow(), utcnow(), pods=[p["name"] for p in new_pods])
    s, e = produce("after-daemonset-restart", 2)
    ids = phase_ids_since(s)
    recovery = wait_for_ids(ids, 40)
    record("after_restart", s, e, bridge_alive=bridge.proc.poll() is None,
           recovery_seconds=recovery, producer_ids=len(ids))

    # Phase 6: replay only events already in the DB and prove idempotency.
    all_events = pod_logs(agent_pods(), global_start)
    seen = {event["event_id"] for _, event in all_events}
    for ts, event in pre_restart_events:
        if event["event_id"] not in seen:
            all_events.append((ts, event))
            seen.add(event["event_id"])
    db_ids_before = db_id_set()
    replay_events = [(ts, ev) for ts, ev in all_events
                     if ev["event_id"] in db_ids_before]
    replay_path = os.path.join(BASE, "replay.jsonl")
    with open(replay_path, "w") as fh:
        for _, event in replay_events:
            fh.write(json.dumps(event) + "\n")
    before_rows = len(db_rows())
    replay = run(
        [sys.executable, "bridge.py", "--log-file", replay_path,
         "--dashboard-url", f"http://127.0.0.1:{DASH_PORT}/api/v1/ingest",
         "--no-spool", "--max-retries", "1"],
        cwd=REPO,
    )
    after_rows = len(db_rows())
    duplicates = 0
    m = re.search(r"'duplicates':\s*(\d+)", replay.stderr)
    if m:
        duplicates = int(m.group(1))
    record("duplicate_replay", utcnow(), utcnow(),
           replayed=len(replay_events), before_rows=before_rows,
           after_rows=after_rows, duplicates=duplicates,
           stderr=replay.stderr[-2000:])

    # Stop the normal bridge before the spool-limit experiment.
    bridge.stop()
    time.sleep(1)

    # Phase 7: bounded spool under an extended collector outage. Replay only
    # the events produced in this phase so old pod-log backlog cannot consume
    # the deliberately small spool.
    dash.stop()
    limit_spool = os.path.join(BASE, "spool-limit")
    s, e = produce("spool-limit", 3)
    limit_events = pod_logs(agent_pods(), s)
    limit_ids = {event["event_id"] for _, event in limit_events}
    limit_path = os.path.join(BASE, "spool-limit.jsonl")
    with open(limit_path, "w") as fh:
        for _, event in limit_events:
            fh.write(json.dumps(event) + "\n")
    limit_replay = run(
        [sys.executable, "bridge.py", "--log-file", limit_path,
         "--dashboard-url", f"http://127.0.0.1:{DASH_PORT}/api/v1/ingest",
         "--spool-dir", limit_spool, "--spool-max-events", "5",
         "--max-retries", "0", "--retry-backoff", "0.05",
         "--http-timeout", "1"],
        cwd=REPO,
    )
    limit_during = len([n for n in os.listdir(limit_spool) if n.endswith(".json")]) \
        if os.path.isdir(limit_spool) else 0
    dash.start()
    limit_flush = run(
        [sys.executable, "bridge.py", "--log-file", "/dev/null",
         "--dashboard-url", f"http://127.0.0.1:{DASH_PORT}/api/v1/ingest",
         "--spool-dir", limit_spool, "--max-retries", "1",
         "--retry-backoff", "0.05", "--http-timeout", "1"],
        cwd=REPO,
    )
    limit_after = len([n for n in os.listdir(limit_spool) if n.endswith(".json")]) \
        if os.path.isdir(limit_spool) else 0
    limit_recovered = len(limit_ids & db_id_set())
    limit_log = limit_replay.stderr + limit_flush.stderr
    record("spool_limit", s, e, producer_events=len(limit_ids),
           spool_during=limit_during, spool_after=limit_after,
           recovered=limit_recovered,
           replay_stderr=limit_replay.stderr[-1200:],
           flush_stderr=limit_flush.stderr[-1200:])
    phases[-1]["missing"] = sorted(limit_ids - db_id_set())

    # Collect producer events across all pods seen during the run. The old
    # DaemonSet pod is deleted by the restart, so its pre-restart lines were
    # captured above before the rollout.
    pods = agent_pods()
    producer = pod_logs(pods, global_start)
    seen_producer = {e["event_id"] for _, e in producer}
    for ts, event in pre_restart_events:
        if event["event_id"] not in seen_producer:
            producer.append((ts, event))
            seen_producer.add(event["event_id"])
    producer.sort(key=lambda pair: pair[0])
    producer_ids = {e["event_id"] for _, e in producer}
    stop_sampler.set()
    sampler.join(timeout=2)
    rows = db_rows()
    db_ids = {r["event_id"] for r in rows}
    db_dupes = len(rows) - len(db_ids)

    def parse_ts(value):
        value = re.sub(r"(\.\d{6})\d+", r"\1", value)
        if value.endswith("Z"):
            value = value[:-1] + "+00:00"
        return dt.datetime.fromisoformat(value)

    # Phase assignment by kubelet wall-clock timestamp.
    for phase in phases:
        ids = set()
        pstart, pend = parse_ts(phase["start"]), parse_ts(phase["end"])
        for ts, event in producer:
            if pstart <= parse_ts(ts) <= pend:
                ids.add(event["event_id"])
        phase["producer_events"] = len(ids)
        phase["recovered"] = len(ids & db_ids)
        phase["missing"] = sorted(ids - db_ids)

    summary = {
        "global_start": global_start,
        "global_end": utcnow(),
        "phases": phases,
        "producer_events": len(producer_ids),
        "db_rows": len(rows),
        "db_unique_event_ids": len(db_ids),
        "recovered": len(producer_ids & db_ids),
        "missing": sorted(producer_ids - db_ids),
        "extra_db_ids": sorted(db_ids - producer_ids)[:20],
        "db_duplicate_rows": db_dupes,
        "spool_peak": spool_peak[0],
        "bridge_log_tail": bridge.read_log()[-4000:],
        "limit_log_tail": limit_log[-4000:],
        "producer_sample": [e["event_id"] for _, e in producer[:5]],
    }
    with open(os.path.join(BASE, "summary.json"), "w") as fh:
        json.dump(summary, fh, indent=2)
    print(json.dumps({k: v for k, v in summary.items()
                      if k not in ("bridge_log_tail", "limit_log_tail")}, indent=2))
    print("SUMMARY_JSON", os.path.join(BASE, "summary.json"))


if __name__ == "__main__":
    main()
