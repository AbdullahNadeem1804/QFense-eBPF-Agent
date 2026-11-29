#!/usr/bin/env python3
"""Minimal fake kubectl for deterministic log-retention/rotation tests.

State lives in $FAKE_STATE:

  pods.json                     list of fake pod records
  logs/<pod>/current.log        current container log
  logs/<pod>/previous.log       previous container log

Each log line is "<RFC3339Z> <json event>". This fake deliberately returns only
what is present on disk, so deleting old lines models kubelet retention and log
rotation without touching the real cluster.
"""
import datetime as dt
import json
import os
import re
import signal
import sys
import time

STATE = os.environ["FAKE_STATE"]
STOP = False


def parse_ts(value):
    value = re.sub(r"(\.\d{6})\d+", r"\1", value)
    if value.endswith("Z"):
        value = value[:-1] + "+00:00"
    try:
        return dt.datetime.fromisoformat(value)
    except ValueError:
        return None


def pods():
    path = os.path.join(STATE, "pods.json")
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def pod_json(pod):
    return {
        "metadata": {
            "name": pod["name"],
            "uid": pod["uid"],
            "namespace": pod.get("namespace", "kube-system"),
        },
        "spec": {
            "nodeName": pod.get("node", "node1"),
            "containers": [{"name": pod.get("container_name", "agent")}],
        },
        "status": {
            "phase": "Running",
            "containerStatuses": [
                {
                    "name": pod.get("container_name", "agent"),
                    "containerID": "containerd://" + pod["container_id"],
                    "restartCount": pod.get("restart_count", 0),
                    "state": {"running": {}},
                }
            ],
        },
    }


def handle_get(args):
    output = ""
    if "-o" in args:
        output = args[args.index("-o") + 1]
    existing = [pod for pod in pods() if pod.get("exists", True)]
    if output == "name":
        for pod in existing:
            print(f"pod/{pod['name']}")
        return 0
    print(json.dumps({"items": [pod_json(pod) for pod in existing]}))
    return 0


def parse_log_args(args):
    pod = None
    previous = False
    follow = False
    since = None
    index = 0
    while index < len(args):
        arg = args[index]
        if arg == "-n":
            index += 2
            continue
        if arg == "-c":
            index += 2
            continue
        if arg == "--tail":
            index += 2
            continue
        if arg == "--previous":
            previous = True
        elif arg == "-f":
            follow = True
        elif arg.startswith("--since-time="):
            since = parse_ts(arg.split("=", 1)[1])
        elif not arg.startswith("-"):
            pod = arg
        index += 1
    return pod, previous, follow, since


def read_log(path, since):
    if not os.path.exists(path):
        return []
    lines = []
    with open(path, encoding="utf-8") as handle:
        for line in handle.read().splitlines():
            match = re.match(r"(\S+)\s+(.*)$", line)
            if not match:
                continue
            timestamp = parse_ts(match.group(1))
            if since is not None and timestamp is not None and timestamp < since:
                continue
            lines.append(line)
    return lines


def handle_logs(args):
    pod_name, previous, follow, since = parse_log_args(args)
    record = next((pod for pod in pods() if pod["name"] == pod_name), None)
    if record is None or not record.get("exists", True):
        print(
            f'error: error from server (NotFound): pods "{pod_name}" not found',
            file=sys.stderr,
        )
        return 1

    filename = "previous.log" if previous else "current.log"
    container_id = record.get("container_id") or "container"
    filename = (
        f"previous-{container_id}.log" if previous else f"{container_id}.log"
    )
    path = os.path.join(STATE, "logs", pod_name, filename)
    if previous and not record.get("previous_available", True):
        print(
            f'previous terminated container "agent" in pod "{pod_name}" '
            "not found",
            file=sys.stderr,
        )
        return 1
    if previous and not os.path.exists(path):
        print(
            f'previous terminated container "agent" in pod "{pod_name}" '
            "not found",
            file=sys.stderr,
        )
        return 1

    emitted = 0
    lines = read_log(path, since)
    for line in lines:
        print(line, flush=True)
    emitted = len(lines)

    if previous or not follow:
        return 0

    # Tail the fake kubelet log until the bridge stops us.
    while not STOP:
        time.sleep(0.1)
        current = read_log(path, since)
        if len(current) > emitted:
            for line in current[emitted:]:
                print(line, flush=True)
            emitted = len(current)
    return 0


def on_signal(_signum, _frame):
    global STOP
    STOP = True


def main(argv):
    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)
    if not argv:
        return 2
    if argv[0] == "get":
        return handle_get(argv[1:])
    if argv[0] == "logs":
        return handle_logs(argv[1:])
    print(f"fake kubectl: unsupported command {argv}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
