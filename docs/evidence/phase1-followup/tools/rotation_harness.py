#!/usr/bin/env python3
"""Deterministic GAP 2 harness for log rotation, retention, and replacement.

Unlike ``recovery_harness.py`` this does not touch Kubernetes. It runs the real
``bridge.py`` against a fake kubectl whose kubelet logs are ordinary files, so
retention/rotation and container replacement can be reproduced exactly.

Phases:
  A. normal streaming
  B. kubelet retention drop: the checkpoint window is gone -> source_log_gap
  C1. container replacement while the bridge is live -> old worker drains
      --previous logs, replacement worker skips the already-recovered tail
  C2. crash at replacement -> replacement worker recovers --previous itself
  D. malformed kubelet timestamp is delivered but never checkpointed
  E. pod deletion before a final drain -> explicit unrecoverable gap

Writes /tmp/opencode/qfense-rotation/report.json.
"""
import datetime as dt
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

REPO = "/home/abdullah/QFense-eBPF-Agent"
BASE = "/tmp/opencode/qfense-rotation"
STATE = os.path.join(BASE, "state")
CHECKPOINTS = os.path.join(BASE, "checkpoints")
SPOOL = os.path.join(BASE, "spool")
REPORT = os.path.join(BASE, "report.json")
FAKE_KUBECTL = os.path.join(
    REPO, "docs/evidence/phase1-followup/tools/fake_kubectl.py"
)
PORT = 5018


def iso(offset):
    base = dt.datetime(2026, 11, 29, 10, 0, 0, tzinfo=dt.timezone.utc)
    return (base + dt.timedelta(seconds=offset)).isoformat().replace("+00:00", "Z")


def event(event_id):
    return {
        "schema_version": "1.0",
        "event_id": event_id,
        "event_type": 2,
        "action": "Keygen Success",
        "pid": 42,
        "proc": "openssl",
        "cgroup_id": 1234,
        "algo": "RSA",
        "timestamp_monotonic_ns": 123456789,
        "clock_domain": "monotonic",
        "source": "host-core-agent",
        "node": "node1",
        "agent_instance": "fake-agent",
    }


def log_path(pod="fake-agent", container="container-old", previous=False):
    name = f"previous-{container}.log" if previous else f"{container}.log"
    return os.path.join(STATE, "logs", pod, name)


def write_log(path, rows):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        for offset, event_id in rows:
            handle.write(f"{iso(offset)} {json.dumps(event(event_id))}\n")


def append_log(path, rows):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "a", encoding="utf-8") as handle:
        for offset, event_id in rows:
            handle.write(f"{iso(offset)} {json.dumps(event(event_id))}\n")


def write_pods(pods):
    with open(os.path.join(STATE, "pods.json"), "w", encoding="utf-8") as handle:
        json.dump(pods, handle, indent=2)


def pod(
    name="fake-agent",
    uid="uid-1",
    container="container-old",
    restart=0,
    exists=True,
    previous_available=True,
):
    return {
        "name": name,
        "uid": uid,
        "namespace": "kube-system",
        "node": "node1",
        "container_name": "agent",
        "container_id": container,
        "restart_count": restart,
        "exists": exists,
        "previous_available": previous_available,
    }


class Collector:
    def __init__(self):
        self.seen = set()
        self.duplicates = 0
        self.lock = threading.Lock()
        self.server = None
        self.thread = None

    def start(self):
        collector = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                payload = self.rfile.read(length)
                try:
                    incoming = json.loads(payload)
                except json.JSONDecodeError:
                    incoming = {}
                event_id = incoming.get("event_id")
                with collector.lock:
                    duplicate = event_id in collector.seen
                    collector.seen.add(event_id)
                    if duplicate:
                        collector.duplicates += 1
                body = json.dumps(
                    {"status": "success", "duplicate": duplicate}
                ).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
        self.thread = threading.Thread(
            target=self.server.serve_forever, daemon=True
        )
        self.thread.start()

    def stop(self):
        if self.server is not None:
            self.server.shutdown()
            self.server.server_close()
            self.server = None

    def wait(self, ids, timeout=20):
        started = time.monotonic()
        while time.monotonic() - started < timeout:
            with self.lock:
                if set(ids) <= self.seen:
                    return round(time.monotonic() - started, 3)
            time.sleep(0.05)
        return None


class Bridge:
    def __init__(self):
        self.proc = None
        self.log_path = os.path.join(BASE, "bridge.log")
        self.log = open(self.log_path, "a")
        self.summaries = []

    def start(self):
        offset = os.path.getsize(self.log_path) if os.path.exists(self.log_path) else 0
        env = {
            **os.environ,
            "FAKE_STATE": STATE,
            "PATH": os.path.dirname(FAKE_KUBECTL) + ":" + os.environ.get("PATH", ""),
        }
        self.proc = subprocess.Popen(
            [
                sys.executable,
                "bridge.py",
                "--kubectl",
                FAKE_KUBECTL,
                "--namespace",
                "kube-system",
                "--selector",
                "app=fake",
                "--dashboard-url",
                f"http://127.0.0.1:{PORT}/api/v1/ingest",
                "--spool-dir",
                SPOOL,
                "--checkpoint-dir",
                CHECKPOINTS,
                "--pod-discovery-interval",
                "0.5",
                "--overlap-seconds",
                "5",
                "--checkpoint-persist-interval",
                "0.2",
                "--spool-flush-interval",
                "0.5",
                "--reconnect-delay",
                "0.2",
                "--reconnect-delay-max",
                "1",
                "--max-retries",
                "0",
                "--http-timeout",
                "1",
                "--kubectl-timeout",
                "5",
                "--recovery-timeout",
                "3",
                "--previous-log-attempts",
                "2",
                "--previous-log-retry-delay",
                "0.2",
            ],
            cwd=REPO,
            env=env,
            stdout=self.log,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        for _ in range(200):
            text = self.read_log()[offset:]
            if "Per-pod recovery:" in text:
                return
            if self.proc.poll() is not None:
                raise RuntimeError("bridge exited: " + text[-2000:])
            time.sleep(0.05)
        raise RuntimeError("bridge did not start")

    def stop(self):
        if not self.proc or self.proc.poll() is not None:
            return
        try:
            os.killpg(self.proc.pid, signal.SIGINT)
        except ProcessLookupError:
            pass
        try:
            self.proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(self.proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            self.proc.wait(timeout=5)
        text = self.read_log()
        matches = re.findall(r"\[\*\] Recovery summary: (\{.*\})", text)
        if matches:
            import ast

            self.summaries.append(ast.literal_eval(matches[-1]))

    def read_log(self):
        return open(self.log_path, errors="replace").read()

    def lines(self, pattern):
        return re.findall(rf"\[\*\] ({pattern}).*", self.read_log())


def read_jsonl(path):
    if not os.path.exists(path):
        return []
    return [
        json.loads(line)
        for line in open(path, encoding="utf-8")
        if line.strip()
    ]


def checkpoints():
    values = []
    for name in os.listdir(CHECKPOINTS) if os.path.isdir(CHECKPOINTS) else []:
        if name.startswith("checkpoint-") and name.endswith(".json"):
            try:
                values.append(
                    json.load(open(os.path.join(CHECKPOINTS, name)))
                )
            except (OSError, json.JSONDecodeError):
                pass
    return sorted(values, key=lambda item: item.get("updated_at") or "")


def find_checkpoint(container_id):
    for value in checkpoints():
        if value.get("container_id") == container_id:
            return value
    return None


def rewrite_checkpoint(container_id, **overrides):
    for name in os.listdir(CHECKPOINTS):
        if not (name.startswith("checkpoint-") and name.endswith(".json")):
            continue
        path = os.path.join(CHECKPOINTS, name)
        value = json.load(open(path))
        if value.get("container_id") != container_id:
            continue
        value.update(overrides)
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(value, handle)
        return value
    raise RuntimeError(f"checkpoint for {container_id} not found")


def main():
    shutil.rmtree(BASE, ignore_errors=True)
    os.makedirs(STATE, exist_ok=True)
    os.makedirs(CHECKPOINTS, exist_ok=True)
    os.makedirs(SPOOL, exist_ok=True)
    os.makedirs(os.path.join(STATE, "logs", "fake-agent"), exist_ok=True)

    write_pods([pod()])
    write_log(
        log_path(),
        [(1, "e1"), (2, "e2"), (3, "e3")],
    )

    collector = Collector()
    collector.start()
    bridge = Bridge()
    phases = []

    def record(name, ids, **extra):
        phases.append(
            {
                "name": name,
                "producer_ids": list(ids),
                "recovered": collector.wait(ids, 20),
                "duplicates_total": collector.duplicates,
                "checkpoints": checkpoints(),
                "gaps": read_jsonl(
                    os.path.join(CHECKPOINTS, "recovery-gaps.jsonl")
                ),
                **extra,
            }
        )

    # A. Normal streaming.
    bridge.start()
    collector.wait(["e1", "e2", "e3"], 20)
    bridge.stop()
    record("normal", ["e1", "e2", "e3"])

    # B. Retention drop. Rewrite the kubelet log so lines older than the
    #    checkpoint are gone. A replay with --since-time cannot see them.
    write_log(
        log_path(),
        [(30, "e4"), (31, "e5"), (32, "e6")],
    )
    bridge.start()
    collector.wait(["e4", "e5", "e6"], 20)
    bridge.stop()
    record(
        "retention_gap",
        ["e4", "e5", "e6"],
        replay_lines=bridge.lines("Replaying"),
        gap_kinds=[
            gap["kind"]
            for gap in read_jsonl(
                os.path.join(CHECKPOINTS, "recovery-gaps.jsonl")
            )
        ],
        checkpoint_after=find_checkpoint("container-old"),
    )

    # C1. Container replaced while following. The old worker must drain the
    #     previous container log; the replacement worker must not duplicate it.
    bridge.start()
    time.sleep(1)
    write_pods([pod(container="container-new", restart=1)])
    write_log(
        log_path(container="container-new", previous=True),
        [(1, "e1"), (2, "e2"), (3, "e3"), (30, "e4"), (31, "e5"), (32, "e6")],
    )
    write_log(
        log_path(container="container-new"),
        [(60, "e7"), (61, "e8"), (62, "e9")],
    )
    collector.wait(["e7", "e8", "e9"], 20)
    bridge.stop()
    record(
        "container_replaced_live",
        ["e7", "e8", "e9"],
        drain_lines=bridge.lines("Draining previous container logs"),
        previous_lines=bridge.lines("Recovering previous container logs"),
        checkpoints=checkpoints(),
    )

    # C2. Crash at replacement. Reset the old checkpoint's recovered markers,
    #     replace the container again, and let the fresh worker replay
    #     --previous itself.
    rewrite_checkpoint(
        "container-new", tail_recovered=False, closed=False, closed_reason=None
    )
    write_pods([pod(container="container-new2", restart=2)])
    write_log(
        log_path(container="container-new2", previous=True),
        [(60, "e7"), (61, "e8"), (62, "e9")],
    )
    write_log(
        log_path(container="container-new2"),
        [(70, "e10"), (71, "e11")],
    )
    bridge.start()
    # Malformed kubelet prefix is delivered but must not advance the checkpoint.
    append_log(log_path(container="container-new2"), [(80, "e12")])
    path = log_path(container="container-new2")
    text = open(path, encoding="utf-8").read()
    text = text.replace(
        f"{iso(80)} ",
        "not-a-timestamp ",
    )
    open(path, "w", encoding="utf-8").write(text)
    append_log(path, [(90, "e13")])
    collector.wait(["e10", "e11", "e12", "e13"], 20)
    bridge.stop()
    record(
        "container_replaced_after_crash",
        ["e10", "e11", "e12", "e13"],
        previous_lines=bridge.lines("Recovering previous container logs"),
        checkpoint_after=find_checkpoint("container-new2"),
    )

    # E. Pod deletion before a final drain: explicit unrecoverable gap.
    bridge.start()
    append_log(log_path(container="container-new2"), [(100, "e14")])
    collector.wait(["e14"], 10)
    write_pods(
        [
            pod(container="container-new2", uid="uid-1", exists=False),
            pod(
                name="fake-agent-2",
                uid="uid-2",
                container="container-new2",
                restart=0,
            ),
        ]
    )
    write_log(
        log_path(pod="fake-agent-2", container="container-new2"),
        [(110, "e15"), (111, "e16")],
    )
    collector.wait(["e15", "e16"], 20)
    bridge.stop()
    record(
        "pod_deleted",
        ["e15", "e16"],
        gap_kinds=[
            gap["kind"]
            for gap in read_jsonl(
                os.path.join(CHECKPOINTS, "recovery-gaps.jsonl")
            )
        ],
        checkpoints=checkpoints(),
    )

    # A second bridge stop is harmless and captures the final summary.

    report = {
        "phases": phases,
        "collector_seen": sorted(collector.seen),
        "collector_duplicates": collector.duplicates,
        "summaries": bridge.summaries,
        "final_checkpoints": checkpoints(),
        "final_gaps": read_jsonl(
            os.path.join(CHECKPOINTS, "recovery-gaps.jsonl")
        ),
    }
    with open(REPORT, "w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2)
    collector.stop()
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
