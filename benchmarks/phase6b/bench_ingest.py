#!/usr/bin/env python3
"""Phase 6B bridge, dashboard and SSE reliability benchmark.

Measurements:

* bridge replay through the real ``bridge.py --log-file`` path into the real
  Flask dashboard and SQLite store, paired with the agent stopped/running,
  exactly as in Phase 6A (2,000 events, 10 pairs);
* direct ``/api/v1/ingest`` latency with one HTTP session;
* SSE delivery for a slow client (no queue loss) and a burst client (the
  dashboard's bounded per-client queue drops the oldest events);
* a high-volume bridge replay;
* bridge interruption: the dashboard is stopped, events are spooled with a
  dead ingest URL, the dashboard is restarted and an empty replay flushes the
  spool back into SQLite. Spool file count/bytes and recovery wall time are
  recorded.

Raw SQLite databases and spool files are deleted after each trial. Only the
CSV/JSON measurements are retained.
"""

import argparse
import ast
import csv
import datetime
import json
import os
import random
import shutil
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path

BENCH = Path(__file__).resolve().parent
REPO = BENCH.parents[1]
RAW = BENCH / "raw" / "ingest"
DASHBOARD = REPO / "web_dashboard.py"
BRIDGE = REPO / "bridge.py"
PORT = 5000
INGEST_URL = f"http://127.0.0.1:{PORT}/api/v1/ingest"
EVENTS_URL = f"http://127.0.0.1:{PORT}/api/v1/events"
STREAM_URL = f"http://127.0.0.1:{PORT}/stream"

sys.path.insert(0, str(BENCH))
import benchlib as lib  # noqa: E402


def utc_now():
    return (
        datetime.datetime.now(datetime.timezone.utc)
        .isoformat()
        .replace("+00:00", "Z")
    )


def build_events(count, prefix="phase6b"):
    """Build valid v1.2 events grouped into three-event operations."""
    actions = ("Context Created", "Keygen Started", "Keygen Success")
    events = []
    base_mono = 1_000_000_000
    for index in range(count):
        group = index // 3
        slot = index % 3
        events.append(
            {
                "schema_version": "1.2",
                "event_id": f"{prefix}-{index:08d}",
                "operation_id": f"{prefix}-op-{group:08d}",
                "event_type": slot,
                "action": actions[slot],
                "pid": 4242,
                "tgid": 4242,
                "tid": 4242,
                "proc": "bench-workload",
                "cgroup_id": 987654,
                "algo": "EC",
                "timestamp_monotonic_ns": base_mono + index * 1000,
                "clock_domain": "monotonic",
                "source": "phase6b-bridge",
                "node": "qfense",
                "agent_instance": "phase6b-bridge",
                "process_start_time_ns": 123456789,
                "process_identity": "4242:123456789",
                "library_id": 1,
                "library_path": "/usr/lib/x86_64-linux-gnu/libcrypto.so.3",
                "library_dev": 64768,
                "library_ino": 402806,
                "implementation": "openssl",
                "probe": "EVP_PKEY_generate",
                "container": "bench",
                "container_id": "phase6b-bench-container",
                "pod_uid": "phase6b-bench-pod-uid",
                "namespace": "default",
                "pod_name": "qfense-bench-pod",
            }
        )
    return events


def write_ndjson(path, events):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for event in events:
            handle.write(json.dumps(event, sort_keys=True) + "\n")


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


def stop_stale_dashboards():
    result = subprocess.run(
        ["pgrep", "-f", "web_dashboard.py"], capture_output=True, text=True
    )
    for token in (result.stdout or "").split():
        try:
            pid = int(token)
        except ValueError:
            continue
        try:
            argv = Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
        except OSError:
            continue
        # Only stop an actual ``python .../web_dashboard.py`` server. The
        # benchmark's own shell command line also contains the filename.
        if not any(part.endswith(b"web_dashboard.py") for part in argv):
            continue
        try:
            os.kill(pid, 15)
        except OSError:
            pass
    time.sleep(0.5)


def start_dashboard(db_path):
    stop_stale_dashboards()
    db_path.parent.mkdir(parents=True, exist_ok=True)
    db_path.unlink(missing_ok=True)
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
    time.sleep(0.1)
    if handle.poll() is not None:
        raise RuntimeError(
            f"dashboard exited (port {PORT} may already be in use)"
        )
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
    rest = stat[stat.rfind(")") + 2 :].split()
    return (int(rest[11]) + int(rest[12])) / os.sysconf("SC_CLK_TCK")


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
    for line in (stderr or "").splitlines():
        if marker in line:
            payload = line.split(marker, 1)[1].strip()
            try:
                return ast.literal_eval(payload)
            except (ValueError, SyntaxError):
                return None
    return None


def bridge_replay(events_file, url=INGEST_URL, spool_dir=None, no_spool=True,
                  retries=2, timeout=600):
    command = [
        sys.executable,
        str(BRIDGE),
        "--log-file",
        str(events_file),
        "--dashboard-url",
        url,
        "--http-timeout",
        "2",
        "--max-retries",
        str(retries),
        "--retry-backoff",
        "0.05",
        "--retry-backoff-max",
        "0.1",
    ]
    if no_spool:
        command.append("--no-spool")
    else:
        command.extend(["--spool-dir", str(spool_dir)])
    before = _children_cpu()
    started = time.perf_counter_ns()
    completed = subprocess.run(
        command,
        cwd=str(REPO),
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    finished = time.perf_counter_ns()
    after = _children_cpu()
    stats = parse_replay_stats(completed.stderr)
    return {
        "wall_s": (finished - started) / 1e9,
        "returncode": completed.returncode,
        "stats": stats or {},
        "cpu_s": (
            (after[0] - before[0]) + (after[1] - before[1])
            if before and after
            else None
        ),
        "stderr_tail": "\n".join((completed.stderr or "").splitlines()[-8:]),
    }


def _children_cpu():
    import resource

    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    return (usage.ru_utime, usage.ru_stime)


def spool_usage(spool_dir):
    if not spool_dir.exists():
        return 0, 0
    count = 0
    total = 0
    for path in spool_dir.glob("event-*.json"):
        count += 1
        try:
            total += path.stat().st_size
        except OSError:
            pass
    return count, total


class StreamReader:
    """Consume ``/stream`` SSE data lines and timestamp receipt."""

    def __init__(self, url=STREAM_URL):
        self.url = url
        self.received = {}
        self.connected = threading.Event()
        self._lock = threading.Lock()
        self._response = None
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._error = None

    def start(self, timeout=10.0):
        self._thread.start()
        if not self.connected.wait(timeout):
            raise RuntimeError("SSE stream did not connect")

    def _run(self):
        try:
            # ``urllib`` iterates by line. ``requests.iter_lines`` buffers
            # until its chunk is full, which delays tiny SSE messages by
            # seconds to minutes on a quiet stream.
            self._response = urllib.request.urlopen(self.url, timeout=60)
            for raw in self._response:
                line = raw.decode("utf-8", "replace").strip()
                if line.startswith(":"):
                    if "connected" in line:
                        self.connected.set()
                    continue
                if not line.startswith("data: "):
                    continue
                received_ns = time.time_ns()
                try:
                    payload = json.loads(line[6:])
                except json.JSONDecodeError:
                    continue
                event_id = payload.get("event_id")
                if event_id:
                    with self._lock:
                        self.received[event_id] = received_ns
        except Exception as exc:  # pragma: no cover - diagnostic path
            self._error = repr(exc)
            self.connected.set()

    def stop(self):
        try:
            if self._response is not None:
                self._response.close()
        except Exception:
            pass
        self._thread.join(timeout=5)


def post_events(events, concurrency=1, interval=0.0):
    """POST events and return per-event latency/status plus send timestamps."""
    import requests

    results = []
    sent = {}
    errors = []
    lock = threading.Lock()

    def worker(batch):
        session = requests.Session()
        for event in batch:
            started = time.time_ns()
            try:
                response = session.post(INGEST_URL, json=event, timeout=10)
                status = response.status_code
            except Exception as exc:  # pragma: no cover
                status = None
                with lock:
                    errors.append(repr(exc))
            finished = time.time_ns()
            with lock:
                results.append(
                    (event["event_id"], (finished - started) / 1e6, status)
                )
                sent[event["event_id"]] = started
            if interval:
                time.sleep(interval)
        session.close()

    if concurrency == 1:
        worker(events)
    else:
        chunks = [[] for _ in range(concurrency)]
        for index, event in enumerate(events):
            chunks[index % concurrency].append(event)
        threads = [
            threading.Thread(target=worker, args=(chunk,))
            for chunk in chunks
            if chunk
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
    return results, sent, errors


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


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--replay-events", type=int, default=2000)
    parser.add_argument("--replay-trials", type=int, default=10)
    parser.add_argument("--high-events", type=int, default=5000)
    parser.add_argument("--high-trials", type=int, default=5)
    parser.add_argument("--posts", type=int, default=500)
    parser.add_argument("--sse-events", type=int, default=300)
    parser.add_argument("--sse-burst", type=int, default=3000)
    parser.add_argument("--recovery-events", type=int, default=2000)
    parser.add_argument("--recovery-trials", type=int, default=3)
    parser.add_argument("--seed", type=int, default=20261130)
    parser.add_argument("--out", default=str(RAW))
    args = parser.parse_args(argv)

    out_dir = Path(args.out).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    rng = random.Random(args.seed)
    lib.ensure_agent_gone()
    stop_stale_dashboards()

    events = build_events(args.replay_events)
    events_file = out_dir / "events.ndjson"
    write_ndjson(events_file, events)

    replay_rows = []
    trial_order = 0
    metadata = {
        "started_at": utc_now(),
        "replay_events": args.replay_events,
        "replay_trials": args.replay_trials,
        "high_events": args.high_events,
        "high_trials": args.high_trials,
        "posts": args.posts,
        "sse_events": args.sse_events,
        "sse_burst": args.sse_burst,
        "recovery_events": args.recovery_events,
        "recovery_trials": args.recovery_trials,
        "seed": args.seed,
    }

    try:
        # Warm up the dashboard once per mode.
        for mode in ("baseline", "agent"):
            if mode == "agent":
                start = lib.start_agent(["openssl"])
                if not start["ok"]:
                    raise RuntimeError("agent did not start")
            else:
                lib.ensure_agent_gone()
            dashboard = start_dashboard(out_dir / "warmup.db")
            try:
                bridge_replay(events_file)
            finally:
                stop_dashboard(dashboard)
                (out_dir / "warmup.db").unlink(missing_ok=True)
        lib.ensure_agent_gone()

        for pair in range(1, args.replay_trials + 1):
            order = ["baseline", "agent"]
            if rng.random() < 0.5:
                order.reverse()
            for position, mode in enumerate(order, start=1):
                trial_order += 1
                if mode == "agent":
                    start = lib.start_agent(["openssl"])
                    if not start["ok"]:
                        raise RuntimeError("agent did not start")
                else:
                    lib.ensure_agent_gone()
                db_path = out_dir / f"replay-{trial_order:02d}.db"
                dashboard = start_dashboard(db_path)
                dashboard_cpu = proc_cpu_seconds(dashboard.pid)
                dashboard_rss = proc_rss_kb(dashboard.pid)
                try:
                    result = bridge_replay(events_file)
                    rows = count_rows(db_path)
                    db_bytes = db_path.stat().st_size
                    dashboard_cpu_after = proc_cpu_seconds(dashboard.pid)
                    dashboard_rss_after = proc_rss_kb(dashboard.pid)
                finally:
                    stop_dashboard(dashboard)
                    db_path.unlink(missing_ok=True)
                stats = result["stats"]
                loss = args.replay_events - rows
                replay_rows.append(
                    {
                        "trial_order": trial_order,
                        "mode": mode,
                        "pair": pair,
                        "position_in_pair": position,
                        "events": args.replay_events,
                        "db_rows": rows,
                        "db_bytes": db_bytes,
                        "delivered": stats.get("delivered"),
                        "event_loss": loss,
                        "event_loss_rate": round(loss / args.replay_events, 6),
                        "elapsed_s": round(result["wall_s"], 6),
                        "throughput_events_s": round(
                            args.replay_events / result["wall_s"], 3
                        ),
                        "bridge_returncode": result["returncode"],
                        "parse_errors": stats.get("parse_errors"),
                        "schema_errors": stats.get("schema_errors"),
                        "delivery_errors": stats.get("delivery_errors"),
                        "bridge_cpu_s": round(result["cpu_s"], 6)
                        if result["cpu_s"] is not None
                        else None,
                        "dashboard_cpu_s": round(
                            dashboard_cpu_after - dashboard_cpu, 6
                        )
                        if dashboard_cpu is not None
                        and dashboard_cpu_after is not None
                        else None,
                        "dashboard_rss_kb": dashboard_rss_after or dashboard_rss,
                    }
                )
                print(
                    f"  replay {trial_order:3d} {mode:8s} "
                    f"{result['wall_s']:7.2f}s rows={rows} loss={loss}",
                    flush=True,
                )
                sys.stdout.flush()
        write_csv(out_dir / "replay_trials.csv", replay_rows)

        # Direct sequential POST latency.
        lib.ensure_agent_gone()
        db_path = out_dir / "direct.db"
        dashboard = start_dashboard(db_path)
        try:
            post_events(events[: min(20, len(events))])
        finally:
            stop_dashboard(dashboard)
            db_path.unlink(missing_ok=True)
        dashboard = start_dashboard(db_path)
        try:
            subset = events[: args.posts]
            started = time.perf_counter_ns()
            results, sent, errors = post_events(subset)
            finished = time.perf_counter_ns()
            rows = count_rows(db_path)
        finally:
            stop_dashboard(dashboard)
            db_path.unlink(missing_ok=True)
        latencies = [item[1] for item in results]
        write_csv(
            out_dir / "direct_posts.csv",
            [
                {
                    "index": index + 1,
                    "event_id": item[0],
                    "latency_ms": round(item[1], 6),
                    "status": item[2],
                }
                for index, item in enumerate(results)
            ],
            ["index", "event_id", "latency_ms", "status"],
        )
        metadata["direct"] = {
            "posts": len(results),
            "rows": rows,
            "errors": len(errors),
            "elapsed_s": (finished - started) / 1e9,
            "p50_ms": lib.percentile(latencies, 0.5),
            "p95_ms": lib.percentile(latencies, 0.95),
            "p99_ms": lib.percentile(latencies, 0.99),
            "throughput_posts_s": len(results)
            / ((finished - started) / 1e9),
        }

        # SSE: slow client should receive everything.
        db_path = out_dir / "sse-slow.db"
        dashboard = start_dashboard(db_path)
        reader = StreamReader()
        try:
            reader.start()
            subset = build_events(args.sse_events, prefix="phase6b-sse-slow")
            results, sent, errors = post_events(
                subset, concurrency=1, interval=0.02
            )
            deadline = time.monotonic() + 10
            while (
                len(reader.received) < len(subset)
                and time.monotonic() < deadline
            ):
                time.sleep(0.05)
            rows = count_rows(db_path)
        finally:
            reader.stop()
            stop_dashboard(dashboard)
            db_path.unlink(missing_ok=True)
        delivery = [
            (reader.received[event_id] - sent[event_id]) / 1e6
            for event_id in reader.received
            if event_id in sent
        ]
        write_csv(
            out_dir / "sse_slow.csv",
            [
                {
                    "event_id": event_id,
                    "sent_ns": sent[event_id],
                    "received_ns": reader.received[event_id],
                    "latency_ms": round(
                        (reader.received[event_id] - sent[event_id]) / 1e6, 6
                    )
                    if event_id in reader.received
                    else None,
                }
                for event_id in sent
            ],
            ["event_id", "sent_ns", "received_ns", "latency_ms"],
        )
        metadata["sse_slow"] = {
            "sent": len(subset),
            "received": len(delivery),
            "db_rows": rows,
            "loss": len(subset) - len(delivery),
            "p50_ms": lib.percentile(delivery, 0.5),
            "p95_ms": lib.percentile(delivery, 0.95),
            "p99_ms": lib.percentile(delivery, 0.99),
            "max_ms": max(delivery) if delivery else None,
            "errors": len(errors),
        }

        # SSE burst: bounded queue is allowed to drop; report exactly how many.
        db_path = out_dir / "sse-burst.db"
        dashboard = start_dashboard(db_path)
        reader = StreamReader()
        try:
            reader.start()
            subset = build_events(args.sse_burst, prefix="phase6b-sse-burst")
            started = time.perf_counter_ns()
            results, sent, errors = post_events(subset, concurrency=16)
            finished = time.perf_counter_ns()
            deadline = time.monotonic() + 10
            last_count = -1
            stable = 0
            while time.monotonic() < deadline:
                count = len(reader.received)
                if count == last_count:
                    stable += 1
                    if stable >= 20:
                        break
                else:
                    stable = 0
                last_count = count
                time.sleep(0.05)
            rows = count_rows(db_path)
        finally:
            reader.stop()
            stop_dashboard(dashboard)
            db_path.unlink(missing_ok=True)
        metadatas = sorted(reader.received)
        metadata["sse_burst"] = {
            "sent": len(subset),
            "received": len(metadatas),
            "db_rows": rows,
            "delivery_loss": len(subset) - len(metadatas),
            "delivery_loss_rate": round(
                (len(subset) - len(metadatas)) / len(subset), 6
            ),
            "post_elapsed_s": (finished - started) / 1e9,
            "post_throughput_s": len(subset) / ((finished - started) / 1e9),
            "errors": len(errors),
        }

        # High-volume bridge replay. A fresh DB per trial is deleted after use.
        high_events = build_events(args.high_events, prefix="phase6b-high")
        high_file = out_dir / "events-high.ndjson"
        write_ndjson(high_file, high_events)
        high_rows = []
        for trial in range(1, args.high_trials + 1):
            db_path = out_dir / f"high-{trial:02d}.db"
            dashboard = start_dashboard(db_path)
            dashboard_cpu = proc_cpu_seconds(dashboard.pid)
            dashboard_rss = proc_rss_kb(dashboard.pid)
            try:
                result = bridge_replay(high_file)
                rows = count_rows(db_path)
                db_bytes = db_path.stat().st_size
                dashboard_cpu_after = proc_cpu_seconds(dashboard.pid)
                dashboard_rss_after = proc_rss_kb(dashboard.pid)
            finally:
                stop_dashboard(dashboard)
                db_path.unlink(missing_ok=True)
            stats = result["stats"]
            loss = args.high_events - rows
            high_rows.append(
                {
                    "trial": trial,
                    "events": args.high_events,
                    "db_rows": rows,
                    "db_bytes": db_bytes,
                    "delivered": stats.get("delivered"),
                    "event_loss": loss,
                    "event_loss_rate": round(loss / args.high_events, 6),
                    "elapsed_s": round(result["wall_s"], 6),
                    "throughput_events_s": round(
                        args.high_events / result["wall_s"], 3
                    ),
                    "bridge_cpu_s": round(result["cpu_s"], 6)
                    if result["cpu_s"] is not None
                    else None,
                    "dashboard_cpu_s": round(
                        dashboard_cpu_after - dashboard_cpu, 6
                    )
                    if dashboard_cpu is not None
                    and dashboard_cpu_after is not None
                    else None,
                    "dashboard_rss_kb": dashboard_rss_after or dashboard_rss,
                    "returncode": result["returncode"],
                }
            )
            print(
                f"  high   {trial:3d} {result['wall_s']:7.2f}s rows={rows} "
                f"loss={loss}",
                flush=True,
            )
        write_csv(out_dir / "high_volume.csv", high_rows)

        # Bridge interruption and recovery.
        recovery_events = build_events(
            args.recovery_events, prefix="phase6b-recovery"
        )
        recovery_file = out_dir / "events-recovery.ndjson"
        empty_file = out_dir / "events-empty.ndjson"
        write_ndjson(recovery_file, recovery_events)
        empty_file.write_text("", encoding="utf-8")
        recovery_rows = []
        for trial in range(1, args.recovery_trials + 1):
            spool_dir = out_dir / f"spool-{trial:02d}"
            shutil.rmtree(spool_dir, ignore_errors=True)
            dead_url = f"http://127.0.0.1:{PORT + 1}/api/v1/ingest"
            # No dashboard is listening, so every event is spooled.
            offline = bridge_replay(
                recovery_file,
                url=dead_url,
                spool_dir=spool_dir,
                no_spool=False,
                retries=0,
            )
            spool_count, spool_bytes = spool_usage(spool_dir)
            db_path = out_dir / f"recovery-{trial:02d}.db"
            dashboard = start_dashboard(db_path)
            try:
                recovered = bridge_replay(
                    empty_file,
                    url=INGEST_URL,
                    spool_dir=spool_dir,
                    no_spool=False,
                    retries=2,
                )
                rows = count_rows(db_path)
                remaining, remaining_bytes = spool_usage(spool_dir)
            finally:
                stop_dashboard(dashboard)
                db_path.unlink(missing_ok=True)
                shutil.rmtree(spool_dir, ignore_errors=True)
            loss = args.recovery_events - rows
            recovery_rows.append(
                {
                    "trial": trial,
                    "spooled_events": spool_count,
                    "spool_bytes": spool_bytes,
                    "offline_elapsed_s": round(offline["wall_s"], 6),
                    "offline_delivery_errors": offline["stats"].get(
                        "delivery_errors"
                    ),
                    "offline_returncode": offline["returncode"],
                    "recovery_elapsed_s": round(recovered["wall_s"], 6),
                    "recovery_throughput_events_s": round(
                        args.recovery_events / recovered["wall_s"], 3
                    )
                    if recovered["wall_s"]
                    else None,
                    "recovered_rows": rows,
                    "remaining_spool_events": remaining,
                    "remaining_spool_bytes": remaining_bytes,
                    "event_loss": loss,
                    "event_loss_rate": round(loss / args.recovery_events, 6),
                    "recovery_delivery_errors": recovered["stats"].get(
                        "delivery_errors"
                    ),
                    "recovery_spool_pending": recovered["stats"].get(
                        "spool_pending"
                    ),
                }
            )
            print(
                f"  recover {trial:3d} spooled={spool_count} "
                f"recovered={rows} loss={loss} "
                f"time={recovered['wall_s']:.2f}s",
                flush=True,
            )
        write_csv(out_dir / "recovery.csv", recovery_rows)

        lib.write_json(out_dir / "summary.json", metadata)
    finally:
        lib.ensure_agent_gone()
        stop_stale_dashboards()
        for path in out_dir.glob("*.db"):
            path.unlink(missing_ok=True)
        for path in out_dir.glob("spool-*"):
            shutil.rmtree(path, ignore_errors=True)

    metadata["finished_at"] = utc_now()
    lib.write_json(out_dir / "summary.json", metadata)
    return 0


if __name__ == "__main__":
    sys.exit(main())
