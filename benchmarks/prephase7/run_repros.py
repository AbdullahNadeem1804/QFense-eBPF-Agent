#!/usr/bin/env python3
"""Reproduce the two pre-Phase 7 attribution defects and their fixes.

1. OpenSSL concurrent contexts: three threads generate RSA, EC and ED25519
   keys at the same time. Before the fix every keygen inherited the last
   context's name; after the fix each thread's events carry its own algorithm.
   A sequential control run is included so the threaded result is not confused
   with a single-threaded attribution bug.

2. Go container replay: the ``container_go`` workload performs one initial
   ECDSA keygen plus 20 rounds of five key generations (101 events). A uprobe
   at the Go function entry double-counted the first call when its goroutine
   stack grew, producing 102. The adapter now attaches after the verified
   stack-guard prologue.

Run from the repository root (Linux, rootless Docker, the loader image built):

    make -C core-agent loader
    python3 benchmarks/prephase7/run_repros.py --go-trials 10
"""

import argparse
import collections
import json
import pathlib
import subprocess
import sys
import time

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(REPO / "benchmarks" / "phase6b"))
import benchlib as lib  # noqa: E402
import run_bench as rb  # noqa: E402

RAW = HERE / "raw"
LIBRARY = "/usr/lib/x86_64-linux-gnu/libcrypto.so.3"


def build(name):
    binary = HERE / name
    source = HERE / f"{name}.c"
    if binary.exists() and binary.stat().st_mtime > source.stat().st_mtime:
        return binary
    subprocess.run(
        ["gcc", "-O2", "-g", "-pthread", str(source), "-o", str(binary),
         LIBRARY],
        check=True,
    )
    return binary


def parse(logs, implementation, proc):
    events = []
    for line in logs.splitlines():
        if '{"schema_version"' not in line:
            continue
        try:
            event = json.loads(line.split(" ", 1)[1].strip())
        except (IndexError, json.JSONDecodeError):
            continue
        if event.get("implementation") != implementation:
            continue
        if proc and event.get("proc") != proc:
            continue
        events.append(event)
    return events


def run_openssl(binary, proc, iterations=None):
    lib.ensure_agent_gone()
    start = lib.start_agent(
        ["openssl"], host_lib=LIBRARY, host_mount=True
    )
    if not start["ok"]:
        raise RuntimeError(f"agent start failed: {start}")
    time.sleep(0.5)
    command = [str(binary)]
    if iterations is not None:
        command.append(str(iterations))
    process = subprocess.run(command, capture_output=True, text=True,
                             timeout=300)
    stop = lib.stop_agent()
    events = parse(stop["logs"], "openssl", proc)
    by_tid = collections.defaultdict(collections.Counter)
    for event in events:
        by_tid[event["tid"]][event["algo"]] += 1
    mixed = [
        tid for tid, counts in by_tid.items()
        if len({algo for algo in counts if algo != "Unknown"}) > 1
    ]
    return {
        "workload_returncode": process.returncode,
        "workload_stdout": process.stdout.strip(),
        "events": len(events),
        "success": dict(collections.Counter(
            e["algo"] for e in events if e["action"] == "Keygen Success")),
        "started": dict(collections.Counter(
            e["algo"] for e in events if e["action"] == "Keygen Started")),
        "context_created": dict(collections.Counter(
            e["algo"] for e in events if e["action"] == "Context Created")),
        "per_thread": {
            str(tid): dict(counts)
            for tid, counts in sorted(by_tid.items(), key=lambda item: str(item[0]))
        },
        "threads_with_mixed_algorithms": len(mixed),
    }


def run_go(trials):
    rows = []
    for index in range(1, trials + 1):
        lib.ensure_agent_gone()
        start = lib.start_agent(["go"])
        if not start["ok"]:
            raise RuntimeError(f"agent start failed: {start}")
        rb.go_container(lib.AGENT_NAME)
        stop = lib.stop_agent()
        events = parse(stop["logs"], "go", None)
        events = [
            e for e in events
            if "go-bench" in (e.get("library_path") or "")
        ]
        counts = collections.Counter(
            e["probe"] for e in events if e.get("probe")
        )
        rows.append({
            "trial": index,
            "observed": len(events),
            "expected": 101,
            "by_probe": dict(counts),
        })
        print(json.dumps(rows[-1], sort_keys=True), flush=True)
    anomalies = [r for r in rows if r["observed"] != 101]
    return {
        "trials": rows,
        "anomalies": len(anomalies),
        "observed_counts": sorted({r["observed"] for r in rows}),
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--go-trials", type=int, default=10)
    parser.add_argument("--openssl-iterations", type=int, default=60)
    parser.add_argument("--skip-go", action="store_true")
    parser.add_argument("--skip-openssl", action="store_true")
    args = parser.parse_args()

    RAW.mkdir(parents=True, exist_ok=True)
    result = {"generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}

    if not args.skip_openssl:
        threaded = build("openssl_threads")
        sequential = build("openssl_seq")
        result["openssl_threaded"] = run_openssl(
            threaded, "openssl_threads", args.openssl_iterations
        )
        result["openssl_sequential_control"] = run_openssl(
            sequential, "openssl_seq"
        )
        print("openssl threaded:", json.dumps(
            result["openssl_threaded"], sort_keys=True))
        print("openssl sequential:", json.dumps(
            result["openssl_sequential_control"], sort_keys=True))

    if not args.skip_go:
        result["go_container"] = run_go(args.go_trials)
        print("go container anomalies:", result["go_container"]["anomalies"])

    output = RAW / "repro.json"
    output.write_text(json.dumps(result, indent=2) + "\n")
    print("wrote", output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
