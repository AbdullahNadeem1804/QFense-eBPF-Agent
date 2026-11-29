#!/usr/bin/env python3
"""Phase 6A bridge/DB ingestion benchmark.

Two independent measurements are produced:

1. Replay throughput. A fixed NDJSON file of valid v1.1 events is replayed
   through the real ``bridge.py --log-file`` path into the real Flask
   dashboard and SQLite store. The measured value is wall-clock replay time,
   persisted-row coverage and event loss. The event file is static, so the
   agent is not in the ingestion path; paired agent-off/agent-on trials are
   still run to show the always-on agent does not perturb the result.

2. Direct ingest latency. The same events are POSTed sequentially to
   ``/api/v1/ingest`` by one HTTP session. This isolates per-request
   HTTP + validation + SQLite latency from bridge overhead and is reported as
   p50/p95/p99.

The dashboard listens on its hard-coded port 5000. The harness starts and
stops it, and uses a fresh database file per trial so row counts are exact.
"""

import argparse
import ast
import csv
import datetime
import json
import os
import random
import statistics
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

BENCH = Path(__file__).resolve().parent
REPO = BENCH.parents[1]
RAW = BENCH / "raw"
DASHBOARD = REPO / "web_dashboard.py"
BRIDGE = REPO / "bridge.py"
INGEST_URL = "http://127.0.0.1:5000/api/v1/ingest"
EVENTS_URL = "http://127.0.0.1:5000/api/v1/events"

sys.path.insert(0, str(BENCH))
from run_bench import (  # noqa: E402
    agent_off,
    agent_on,
    ensure_bench_image,
    percentile,
    restore_original_image,
)


def utc_now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat().replace(
        "+00:00", "Z"
    )


def build_events(count):
    """Build ``count`` valid v1.1 events, grouped in 3-event operations."""
    actions = (0, 1, 2)
    names = ("Context Created", "Keygen Started", "Keygen Success")
    events = []
    base_mono = 1_000_000_000
    for index in range(count):
        group = index // 3
        slot = index % 3
        event = {
            "schema_version": "1.1",
            "event_id": f"phase6a-bridge-{group:08d}-{slot}",
            "operation_id": f"phase6a-bridge-op-{group:08d}",
            "event_type": actions[slot],
            "action": names[slot],
            "pid": 4242,
            "tgid": 4242,
            "tid": 4242,
            "proc": "bench-workload",
            "cgroup_id": 987654,
            "algo": "EC",
            "timestamp_monotonic_ns": base_mono + index * 1000,
            "clock_domain": "monotonic",
            "source": "kubernetes-core-agent",
            "node": "qfense",
            "agent_instance": "phase6a-bridge",
            "process_start_time_ns": 123456789,
            "process_identity": "4242:123456789",
            "library_id": 1,
            "library_path": "/usr/lib/x86_64-linux-gnu/libcrypto.so.3",
            "library_dev": 203,
            "library_ino": 575783,
            "container": "bench",
            "container_id": "phase6a-bench-container",
            "pod_uid": "phase6a-bench-pod-uid",
            "namespace": "default",
            "pod_name": "qfense-bench-pod",
        }
        events.append(event)
    return events


def wait_for_dashboard(timeout=30.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(EVENTS_URL, timeout=0.5) as response:
                if response.status == 200:
                    return True
        except Exception:
            time.sleep(0.05)
    return False


def start_dashboard(db_path):
    db_path.parent.mkdir(parents=True, exist_ok=True)
    if db_path.exists():
        db_path.unlink()
    env = os.environ.copy()
    env["QFENSE_DB"] = str(db_path)
    handle = subprocess.Popen(
        [sys.executable, str(DASHBOARD)],
        cwd=str(REPO),
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    if not wait_for_dashboard():
        handle.kill()
        raise RuntimeError("dashboard did not start")
    return handle


def stop_dashboard(handle):
    handle.terminate()
    try:
        handle.wait(timeout=10)
    except subprocess.TimeoutExpired:
        handle.kill()
        handle.wait(timeout=10)


def count_rows(db_path):
    import sqlite3

    conn = sqlite3.connect(str(db_path))
    try:
        return conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    finally:
        conn.close()


def proc_cpu_seconds(pid):
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
    except OSError:
        return None
    # The comm field may contain spaces; split after the closing parenthesis.
    rest = stat[stat.rfind(")") + 2 :].split()
    ticks = int(rest[11]) + int(rest[12])
    return ticks / os.sysconf("SC_CLK_TCK")


def proc_rss_kb(pid):
    try:
        for line in Path(f"/proc/{pid}/status").read_text().splitlines():
            if line.startswith("VmRSS:"):
                return int(line.split()[1])
    except (OSError, ValueError):
        pass
    return None


def parse_replay_stats(stderr):
    marker = "[*] Replay complete:"
    for line in stderr.splitlines():
        if marker in line:
            payload = line.split(marker, 1)[1].strip()
            try:
                return ast.literal_eval(payload)
            except (ValueError, SyntaxError):
                return None
    return None


def replay(events_file, timeout=600):
    command = [
        sys.executable,
        str(BRIDGE),
        "--log-file",
        str(events_file),
        "--dashboard-url",
        INGEST_URL,
        "--no-spool",
    ]
    started = time.perf_counter_ns()
    completed = subprocess.run(
        command, cwd=str(REPO), capture_output=True, text=True, timeout=timeout
    )
    finished = time.perf_counter_ns()
    return completed, finished - started


def direct_ingest(events, timeout=10.0):
    """POST each event sequentially and time each request."""
    import requests

    latencies = []
    statuses = []
    session = requests.Session()
    started = time.perf_counter_ns()
    for event in events:
        request_start = time.perf_counter_ns()
        response = session.post(INGEST_URL, json=event, timeout=timeout)
        request_end = time.perf_counter_ns()
        latencies.append((request_end - request_start) / 1e6)
        statuses.append(response.status_code)
    finished = time.perf_counter_ns()
    session.close()
    return latencies, statuses, finished - started


def write_csv(path, rows, fieldnames):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--events", type=int, default=2000)
    parser.add_argument("--trials", type=int, default=5)
    parser.add_argument("--posts", type=int, default=300)
    parser.add_argument("--warmups", type=int, default=1)
    parser.add_argument("--seed", type=int, default=20261129)
    parser.add_argument("--settle", type=float, default=5.0)
    parser.add_argument("--out", default=str(RAW / "bridge"))
    args = parser.parse_args(argv)

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    rng = random.Random(args.seed)

    # Use the same source-built loader as the workload trials.
    ensure_bench_image()

    events = build_events(args.events)
    events_file = out_dir / "events.ndjson"
    events_file.write_text(
        "\n".join(json.dumps(event) for event in events) + "\n", encoding="utf-8"
    )

    rows = []
    trial_order = 0
    metadata = {
        "started_at": utc_now(),
        "events": args.events,
        "trials": args.trials,
        "posts": args.posts,
        "seed": args.seed,
        "ingest_url": INGEST_URL,
    }

    try:
        # Warm-up once per mode, not recorded.
        for mode in ("baseline", "agent"):
            if mode == "agent":
                agent_on(settle=args.settle)
            else:
                agent_off()
            dashboard = start_dashboard(out_dir / "warmup.db")
            try:
                replay(events_file)
            finally:
                stop_dashboard(dashboard)

        for pair in range(1, args.trials + 1):
            order = ["baseline", "agent"]
            if rng.random() < 0.5:
                order.reverse()
            for position, mode in enumerate(order, start=1):
                trial_order += 1
                if mode == "agent":
                    agent_on(settle=args.settle)
                else:
                    agent_off()
                db_path = out_dir / f"trial-{trial_order:02d}.db"
                dashboard = start_dashboard(db_path)
                dashboard_cpu = proc_cpu_seconds(dashboard.pid)
                dashboard_rss = proc_rss_kb(dashboard.pid)
                try:
                    completed, elapsed_ns = replay(events_file)
                    db_rows = count_rows(db_path)
                    dashboard_cpu_after = proc_cpu_seconds(dashboard.pid)
                    dashboard_rss_after = proc_rss_kb(dashboard.pid)
                finally:
                    stop_dashboard(dashboard)

                stats = parse_replay_stats(completed.stderr)
                delivered = stats.get("delivered") if stats else None
                loss = args.events - db_rows
                elapsed_s = elapsed_ns / 1e9
                rows.append(
                    {
                        "trial_order": trial_order,
                        "workload": "bridge_replay",
                        "mode": mode,
                        "pair": pair,
                        "position_in_pair": position,
                        "events": args.events,
                        "db_rows": db_rows,
                        "delivered": delivered,
                        "event_loss": loss,
                        "event_loss_rate": round(loss / args.events, 6),
                        "elapsed_s": round(elapsed_s, 6),
                        "throughput_events_s": round(args.events / elapsed_s, 3),
                        "bridge_returncode": completed.returncode,
                        "parse_errors": stats.get("parse_errors") if stats else None,
                        "schema_errors": stats.get("schema_errors") if stats else None,
                        "delivery_errors": stats.get("delivery_errors")
                        if stats
                        else None,
                        "dashboard_cpu_s": round(dashboard_cpu_after - dashboard_cpu, 6)
                        if dashboard_cpu is not None
                        and dashboard_cpu_after is not None
                        else None,
                        "dashboard_rss_kb": dashboard_rss_after or dashboard_rss,
                    }
                )
                print(
                    f"    trial {trial_order:3d} bridge_replay {mode:8s} "
                    f"elapsed={elapsed_s:7.3f}s rows={db_rows} loss={loss}"
                )

        # Direct POST latency with a fresh database, agent on for realism.
        agent_on(settle=args.settle)
        db_path = out_dir / "direct.db"
        dashboard = start_dashboard(db_path)
        try:
            # Warm-up post, not recorded.
            direct_ingest(events[: min(20, len(events))])
            subset = events[: args.posts]
            # The warm-up inserted the same event_ids; reset with a fresh DB.
            stop_dashboard(dashboard)
            db_path.unlink(missing_ok=True)
            dashboard = start_dashboard(db_path)
            latencies, statuses, elapsed_ns = direct_ingest(subset)
            db_rows = count_rows(db_path)
        finally:
            stop_dashboard(dashboard)

        post_rows = [
            {"index": index + 1, "latency_ms": round(value, 6), "status": status}
            for index, (value, status) in enumerate(zip(latencies, statuses))
        ]
        write_csv(
            out_dir / "direct_posts.csv",
            post_rows,
            ["index", "latency_ms", "status"],
        )
        elapsed_s = elapsed_ns / 1e9
        summary = {
            "posts": len(subset),
            "db_rows": db_rows,
            "event_loss": len(subset) - db_rows,
            "non_200": sum(1 for status in statuses if status != 200),
            "elapsed_s": round(elapsed_s, 6),
            "throughput_posts_s": round(len(subset) / elapsed_s, 3),
            "latency_mean_ms": round(statistics.fmean(latencies), 6),
            "latency_median_ms": round(statistics.median(latencies), 6),
            "latency_stdev_ms": round(statistics.stdev(latencies), 6)
            if len(latencies) > 1
            else 0.0,
            "latency_p95_ms": round(percentile(latencies, 0.95), 6),
            "latency_p99_ms": round(percentile(latencies, 0.99), 6),
            "latency_max_ms": round(max(latencies), 6),
        }
        (out_dir / "direct_summary.json").write_text(
            json.dumps(summary, indent=2) + "\n", encoding="utf-8"
        )
        print(f"    direct ingest: {summary}")

    finally:
        try:
            agent_on(settle=2.0)
        except Exception as exc:  # pragma: no cover - best effort
            print(f"[!] could not restart agent: {exc}", file=sys.stderr)
        try:
            restore_original_image()
        except Exception as exc:  # pragma: no cover - best effort
            print(f"[!] could not restore image: {exc}", file=sys.stderr)

    fields = [
        "trial_order",
        "workload",
        "mode",
        "pair",
        "position_in_pair",
        "events",
        "db_rows",
        "delivered",
        "event_loss",
        "event_loss_rate",
        "elapsed_s",
        "throughput_events_s",
        "bridge_returncode",
        "parse_errors",
        "schema_errors",
        "delivery_errors",
        "dashboard_cpu_s",
        "dashboard_rss_kb",
    ]
    write_csv(out_dir / "trials.csv", rows, fields)
    metadata["finished_at"] = utc_now()
    (out_dir / "run.json").write_text(
        json.dumps(metadata, indent=2) + "\n", encoding="utf-8"
    )
    print(f"wrote {out_dir / 'trials.csv'}")
    print(f"wrote {out_dir / 'direct_posts.csv'}")
    print(f"wrote {out_dir / 'direct_summary.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
