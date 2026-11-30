#!/usr/bin/env python3
"""Shared helpers for the Phase 6B measurement harness.

The harness runs the real CO-RE loader as a privileged Docker container with
``--pid=host``. Baseline trials run exactly the same workloads with that
container stopped. Agent and baseline workloads are therefore byte-identical;
only the loader's presence changes. The Phase 6A K3s DaemonSet is not used
because the K3s API is not the subject of this phase and direct Docker keeps
agent start/stop timing observable.
"""

import csv
import datetime
import json
import os
import re
import signal
import subprocess
import sys
import time
from pathlib import Path

BENCH = Path(__file__).resolve().parent
REPO = BENCH.parents[1]
RAW = BENCH / "raw"
BIN = BENCH / "bin"
LOADER = REPO / "core-agent" / "loader"
IMAGE = os.environ.get("QFENSE_AGENT_IMAGE", "qfense-core:v1")
AGENT_NAME = "qfense-6b-agent"
CLK_TCK = os.sysconf("SC_CLK_TCK")
BOOTSTRAP = datetime.datetime.now(datetime.timezone.utc)


def now_ns():
    return time.time_ns()


def boot_wall_ns():
    return time.time_ns() - time.clock_gettime_ns(time.CLOCK_MONOTONIC)


def utc_now():
    return (
        datetime.datetime.now(datetime.timezone.utc)
        .isoformat()
        .replace("+00:00", "Z")
    )


def parse_rfc3339_ns(value):
    value = value.strip()
    if value.endswith("Z") or value.endswith("z"):
        value = value[:-1]
    if "." in value:
        base, fraction = value.split(".", 1)
        fraction = (fraction + "000000000")[:9]
    else:
        base, fraction = value, "000000000"
    parsed = datetime.datetime.strptime(base, "%Y-%m-%dT%H:%M:%S")
    delta = parsed - datetime.datetime(1970, 1, 1)
    return (delta.days * 86400 + delta.seconds) * 1_000_000_000 + int(
        fraction
    )


def run(command, timeout=180, env=None, check=False, text=True):
    result = subprocess.run(
        command,
        capture_output=True,
        text=text,
        timeout=timeout,
        env=env,
    )
    if check and result.returncode != 0:
        raise RuntimeError(
            f"command failed ({result.returncode}): {' '.join(command)}\n"
            f"stdout={result.stdout}\nstderr={result.stderr}"
        )
    return result


def docker(*args, **kwargs):
    return run(["docker", *args], **kwargs)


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


def describe(values):
    import statistics

    clean = [float(v) for v in values if v is not None]
    if not clean:
        return {"count": 0}
    return {
        "count": len(clean),
        "mean": statistics.fmean(clean),
        "median": statistics.median(clean),
        "stdev": statistics.stdev(clean) if len(clean) > 1 else 0.0,
        "min": min(clean),
        "max": max(clean),
        "p95": percentile(clean, 0.95),
    }


def parse_last_json(text):
    for line in reversed((text or "").splitlines()):
        line = line.strip()
        if line.startswith("{"):
            try:
                return json.loads(line)
            except json.JSONDecodeError:
                continue
    return {}


def run_workload(command, env=None, timeout=300):
    """Run one host workload and return wall, CPU, RSS and its JSON result."""
    started = time.perf_counter_ns()
    completed = run(command, timeout=timeout, env=env)
    finished = time.perf_counter_ns()
    if completed.returncode != 0:
        raise RuntimeError(
            f"workload failed: {' '.join(command)}\n"
            f"stdout={completed.stdout}\nstderr={completed.stderr}"
        )
    payload = parse_last_json(completed.stdout)
    payload["wall_ns"] = finished - started
    return payload


def run_concurrent(commands, env=None, timeout=300):
    """Run several host commands at once; wall is the full concurrent span."""
    started = time.perf_counter_ns()
    procs = []
    for command in commands:
        procs.append(
            (
                command,
                subprocess.Popen(
                    command,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    env=env,
                ),
            )
        )
    results = []
    for command, proc in procs:
        stdout, stderr = proc.communicate(timeout=timeout)
        if proc.returncode != 0:
            raise RuntimeError(
                f"concurrent workload failed: {' '.join(command)}\n"
                f"stdout={stdout}\nstderr={stderr}"
            )
        results.append(parse_last_json(stdout))
    finished = time.perf_counter_ns()
    return {
        "wall_ns": finished - started,
        "cpu_user_s": sum(float(item.get("cpu_user_s") or 0) for item in results),
        "cpu_sys_s": sum(float(item.get("cpu_sys_s") or 0) for item in results),
        "maxrss_kb": max(
            (int(item.get("maxrss_kb") or 0) for item in results), default=0
        ),
        "children": [
            {"command": command, **item}
            for command, item in zip((c for c, _ in procs), results)
        ],
    }


# ---------------------------------------------------------------------------
# Agent lifecycle
# ---------------------------------------------------------------------------

ALL_ADAPTERS = ("openssl", "boringssl", "gnutls", "go")


def agent_command(enable, scan_ms=200, grace=3, host_lib=None, host_mount=True):
    command = [
        "docker",
        "run",
        "-d",
        "--name",
        AGENT_NAME,
        "--privileged",
        "--pid=host",
        "--network=host",
        # The release image sets /app/loader as ENTRYPOINT; override it so the
        # freshly built loader mounted below is the one that runs, independent
        # of the binary baked into the image.
        "--entrypoint",
        "./loader",
        "-v",
        "/sys/kernel/tracing:/sys/kernel/tracing",
        "-v",
        (
            f"{host_mount}:/host/lib:ro"
            if isinstance(host_mount, str)
            else "/lib:/host/lib:ro"
        ),
        "-v",
        f"{LOADER}:/app/loader:ro",
        IMAGE,
        "--scan-interval-ms",
        str(scan_ms),
        "--grace-seconds",
        str(grace),
    ]
    if host_lib:
        command.extend(["--host-lib", host_lib])
    for adapter in ALL_ADAPTERS:
        if adapter not in enable:
            command.extend(["--disable-adapter", adapter])
    return command


def agent_logs(name=AGENT_NAME):
    # The loader writes events to stdout and diagnostics to stderr. Docker
    # keeps the streams separate; combine them after collection. Every line
    # carries its own timestamp prefix, so cross-stream ordering is derivable.
    result = docker("logs", "-t", name, timeout=120)
    result.stdout = (result.stdout or "") + (result.stderr or "")
    result.stderr = ""
    return result


def log_line_timestamp(line):
    parts = line.split(" ", 1)
    if len(parts) != 2:
        return None
    try:
        return parse_rfc3339_ns(parts[0])
    except ValueError:
        return None


def wait_agent_needles(needles, timeout=20.0, name=AGENT_NAME):
    """Wait until every substring appears in the agent log.

    Returns ``(ok, first_seen_ns_by_needle, logs_text)``. Log timestamps come
    from Docker and share the host clock, so they can be compared directly with
    ``time.time_ns()``.
    """
    deadline = time.monotonic() + timeout
    seen = {}
    text = ""
    while time.monotonic() < deadline:
        result = agent_logs(name)
        text = result.stdout or ""
        for needle in needles:
            if needle in seen:
                continue
            for line in text.splitlines():
                if needle in line:
                    stamp = log_line_timestamp(line)
                    if stamp:
                        seen[needle] = stamp
                    break
        if len(seen) == len(needles):
            return True, seen, text
        time.sleep(0.05)
    return False, seen, text


def start_agent(enable, wait_needles=None, timeout=20.0, host_mount=True,
                host_lib=None):
    docker("rm", "-f", AGENT_NAME, timeout=30)
    command = agent_command(enable, host_mount=host_mount, host_lib=host_lib)
    started = time.time_ns()
    docker(*command[1:], timeout=30, check=True)
    needles = wait_needles or ["[*] QFense CO-RE agent"]
    ok, stamps, text = wait_agent_needles(needles, timeout=timeout)
    attach_ns = None
    if stamps:
        attach_ns = max(stamps.values())
    return {
        "ok": ok,
        "start_ns": started,
        "attach_ns": attach_ns,
        "setup_s": (attach_ns - started) / 1e9 if attach_ns else None,
        "needles": list(needles),
        "logs": text,
    }


def stop_agent(keep_logs=True, timeout=10):
    started = time.perf_counter_ns()
    docker("stop", "-t", str(timeout), AGENT_NAME, timeout=timeout + 20)
    stopped = time.perf_counter_ns()
    result = agent_logs(AGENT_NAME)
    logs = result.stdout or ""
    docker("rm", "-f", AGENT_NAME, timeout=30)
    return {
        "cleanup_s": (stopped - started) / 1e9,
        "logs": logs if keep_logs else "",
    }


def ensure_agent_gone():
    docker("rm", "-f", AGENT_NAME, timeout=30)


def agent_probe():
    result = run(["pgrep", "-x", "loader"], timeout=10)
    pids = []
    for token in (result.stdout or "").split():
        try:
            pids.append(int(token))
        except ValueError:
            pass
    if not pids:
        return {"cpu_ticks": None, "rss_kb": None, "pids": []}
    ticks = 0
    rss = 0
    for pid in pids:
        try:
            stat = Path(f"/proc/{pid}/stat").read_text()
            rest = stat[stat.rfind(")") + 2 :].split()
            ticks += int(rest[11]) + int(rest[12])
            for line in Path(f"/proc/{pid}/status").read_text().splitlines():
                if line.startswith("VmRSS:"):
                    rss += int(line.split()[1])
                    break
        except (OSError, ValueError, IndexError):
            continue
    return {"cpu_ticks": ticks, "rss_kb": rss or None, "pids": pids}


def agent_cpu_delta(before, after):
    if not before or not after:
        return None
    if before.get("cpu_ticks") is None or after.get("cpu_ticks") is None:
        return None
    if before.get("pids") != after.get("pids"):
        return None
    return (after["cpu_ticks"] - before["cpu_ticks"]) / CLK_TCK


# ---------------------------------------------------------------------------
# Event parsing
# ---------------------------------------------------------------------------

STATS_RE = re.compile(r"\[stats\]\s+(.*)$")


def parse_stats(logs):
    for line in (logs or "").splitlines():
        match = STATS_RE.search(line.strip())
        if not match:
            continue
        stats = {}
        for item in match.group(1).split():
            if "=" in item:
                key, value = item.split("=", 1)
                try:
                    stats[key] = int(value)
                except ValueError:
                    stats[key] = value
        return stats
    return {}


def parse_events(logs, start_ns, end_ns, boot_wall, implementations=None,
                 proc=None, path_substr=None, keep_raw=False):
    """Parse JSON events from ``docker logs -t`` output.

    ``path_substr`` is applied to ``library_path`` so a Go benchmark can ignore
    unrelated Go processes on the same host. Returned latency is observation
    latency at the Docker log, not the eBPF program duration.
    """
    events = []
    for line in (logs or "").splitlines():
        stamp = log_line_timestamp(line)
        if stamp is None:
            continue
        if stamp < start_ns - 1_000_000_000:
            continue
        if stamp > end_ns + 8_000_000_000:
            continue
        body = line.split(" ", 1)[1].strip()
        if not body.startswith("{"):
            continue
        try:
            event = json.loads(body)
        except json.JSONDecodeError:
            continue
        if "event_id" not in event:
            continue
        if event.get("schema_version") != "1.2":
            continue
        if implementations and event.get("implementation") not in implementations:
            continue
        if proc and event.get("proc") != proc:
            continue
        if path_substr and path_substr not in (event.get("library_path") or ""):
            continue
        monotonic = event.get("timestamp_monotonic_ns")
        latency_ns = None
        if isinstance(monotonic, int) and boot_wall is not None:
            latency_ns = stamp - (boot_wall + monotonic)
        events.append(
            {
                "event_id": event.get("event_id"),
                "implementation": event.get("implementation"),
                "probe": event.get("probe"),
                "action": event.get("action"),
                "algo": event.get("algo"),
                "proc": event.get("proc"),
                "pid": event.get("pid"),
                "library_path": event.get("library_path"),
                "container": event.get("container"),
                "container_id": event.get("container_id"),
                "cgroup_id": event.get("cgroup_id"),
                "timestamp_monotonic_ns": monotonic,
                "log_ts_ns": stamp,
                "latency_ns": latency_ns,
                **({"raw_event": event} if keep_raw else {}),
            }
        )
    return events


def count_actions(events):
    counts = {}
    for event in events:
        key = event.get("action") or "UNKNOWN"
        counts[key] = counts.get(key, 0) + 1
    return counts


# ---------------------------------------------------------------------------
# CSV / metadata
# ---------------------------------------------------------------------------

def write_csv(path, rows, fieldnames=None):
    path.parent.mkdir(parents=True, exist_ok=True)
    if not rows:
        if fieldnames:
            with path.open("w", newline="", encoding="utf-8") as handle:
                csv.DictWriter(handle, fieldnames=fieldnames).writeheader()
        return
    names = fieldnames or list(rows[0].keys())
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=names, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def write_json(path, document):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document, indent=2, sort_keys=False) + "\n")


def read_json(path, default=None):
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return default


def git_commit():
    result = run(["git", "-C", str(REPO), "rev-parse", "HEAD"], timeout=10)
    return (result.stdout or "").strip() or None
