#!/usr/bin/env python3
"""Phase 6B static/runtime correlation timing.

Scaling uses generated CycloneDX inventories and matching v1.2 runtime events.
Each component owns a unique library path, so every Keygen Success observation
has exactly one honest static candidate. The same generator is used for every
size, which keeps the matching work per component constant.

A second stage runs correlation over the real OpenSSL events captured by the
Phase 6B workload benchmark. No identity is guessed: the static inventory uses
only the library path observed in those events.

Wall time is external. CPU is the child ``ru_utime + ru_stime`` delta and peak
RSS is sampled from ``/proc/<pid>/status`` while the process runs.
"""

import argparse
import csv
import json
import os
import resource
import statistics
import subprocess
import sys
import time
from pathlib import Path

BENCH = Path(__file__).resolve().parent
REPO = BENCH.parents[1]
RAW = BENCH / "raw" / "correlation"
CORRELATION = REPO / "correlation.py"

sys.path.insert(0, str(BENCH))
import benchlib as lib  # noqa: E402


def build_static(components):
    items = []
    for index in range(components):
        library = f"/opt/qfense/bench/lib{index}/libcrypto.so.3"
        items.append(
            {
                "type": "cryptographic-asset",
                "bom-ref": f"bench-static-{index:05d}",
                "name": "EC",
                "properties": [
                    {"name": "language", "value": "C"},
                    {
                        "name": "file_location",
                        "value": f"services/svc{index}/keys.c",
                    },
                    {"name": "line_number", "value": str(10 + index)},
                    {"name": "library_path", "value": library},
                ],
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "algorithmFamily": "EC",
                        "primitive": "pke",
                        "cryptoFunctions": ["keygen"],
                    },
                },
            }
        )
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": (
            "urn:uuid:00000000-0000-4000-8000-00000000006b"
        ),
        "metadata": {
            "timestamp": "2026-11-30T00:00:00Z",
            "tools": [{"vendor": "QFense", "name": "phase6b-bench"}],
        },
        "components": items,
    }


def build_runtime(components, events_per_component=3):
    actions = ("Context Created", "Keygen Started", "Keygen Success")
    events = []
    index = 0
    for component in range(components):
        library = f"/opt/qfense/bench/lib{component}/libcrypto.so.3"
        for slot in range(events_per_component):
            events.append(
                {
                    "schema_version": "1.2",
                    "event_id": f"corr-{component:05d}-{slot}",
                    "operation_id": f"corr-op-{component:05d}",
                    "event_type": slot,
                    "action": actions[slot % 3],
                    "pid": 5000 + component,
                    "tgid": 5000 + component,
                    "tid": 5000 + component,
                    "proc": f"bench-{component}",
                    "cgroup_id": 900000 + component,
                    "algo": "EC",
                    "timestamp_monotonic_ns": 1_000_000_000
                    + index * 1000,
                    "clock_domain": "monotonic",
                    "source": "phase6b-correlation",
                    "node": "qfense",
                    "agent_instance": "phase6b-correlation",
                    "process_start_time_ns": 100_000_000 + component,
                    "process_identity": f"{5000 + component}:{100_000_000 + component}",
                    "library_id": component + 1,
                    "library_path": library,
                    "library_dev": 64768,
                    "library_ino": 400000 + component,
                    "implementation": "openssl",
                    "probe": "EVP_PKEY_generate",
                    "container": "bench",
                    "container_id": "phase6b-corr-container",
                    "pod_uid": "phase6b-corr-pod",
                    "namespace": "default",
                    "pod_name": "qfense-corr-bench",
                }
            )
            index += 1
    return events


def write_fixtures(components, fixtures_dir):
    fixtures_dir.mkdir(parents=True, exist_ok=True)
    static_path = fixtures_dir / f"static-{components:05d}.json"
    runtime_path = fixtures_dir / f"runtime-{components:05d}.jsonl"
    static_path.write_text(
        json.dumps(build_static(components), indent=2) + "\n", encoding="utf-8"
    )
    with runtime_path.open("w", encoding="utf-8") as handle:
        for event in build_runtime(components):
            handle.write(json.dumps(event, sort_keys=True) + "\n")
    return static_path, runtime_path


def real_static():
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:00000000-0000-4000-8000-00000000006c",
        "metadata": {
            "timestamp": "2026-11-30T00:00:00Z",
            "tools": [{"vendor": "QFense", "name": "phase6b-real"}],
        },
        "components": [
            {
                "type": "cryptographic-asset",
                "bom-ref": "bench-real-ec",
                "name": "EC",
                "properties": [
                    {"name": "language", "value": "C"},
                    {
                        "name": "file_location",
                        "value": "benchmarks/phase6b/workloads/openssl_bench.c",
                    },
                    {"name": "line_number", "value": "1"},
                    {
                        "name": "library_path",
                        "value": "/lib/x86_64-linux-gnu/libcrypto.so.3",
                    },
                ],
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "algorithmFamily": "EC",
                        "primitive": "pke",
                        "cryptoFunctions": ["keygen"],
                    },
                },
            }
        ],
    }


def child_cpu():
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    return usage.ru_utime, usage.ru_stime, usage.ru_maxrss


def run_correlation(static_path, runtime_path, output_path, ground_truth=None,
                    timeout=300):
    command = [
        sys.executable,
        str(CORRELATION),
        "--static",
        str(static_path),
        "--runtime",
        str(runtime_path),
        "--json",
        str(output_path),
    ]
    if ground_truth:
        command.extend(["--ground-truth", str(ground_truth)])
    before = child_cpu()
    started = time.perf_counter_ns()
    process = subprocess.Popen(
        command,
        cwd=str(REPO),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    peak_rss = 0
    while process.poll() is None:
        try:
            for line in Path(f"/proc/{process.pid}/status").read_text().splitlines():
                if line.startswith("VmHWM:"):
                    peak_rss = max(peak_rss, int(line.split()[1]))
                    break
        except (OSError, ValueError, IndexError):
            pass
        time.sleep(0.002)
    _, stderr = process.communicate(timeout=timeout)
    finished = time.perf_counter_ns()
    after = child_cpu()
    cpu_s = (after[0] - before[0]) + (after[1] - before[1])
    maxrss = max(peak_rss, after[2])
    try:
        document = json.loads(Path(output_path).read_text())
    except (OSError, ValueError):
        document = {}
    return {
        "wall_ms": (finished - started) / 1e6,
        "cpu_s": cpu_s,
        "maxrss_kb": maxrss,
        "returncode": process.returncode,
        "stderr_tail": "\n".join((stderr or "").splitlines()[-6:]),
        "document": document,
    }


def summarise(document):
    if not document:
        return {}
    summary = document.get("summary") or {}
    metrics = document.get("metrics") or {}
    return {
        "findings": summary.get("findings"),
        "matched": (summary.get("drift") or {}).get("MATCHED"),
        "static_components": summary.get("static_components"),
        "runtime_observations": summary.get("runtime_observations"),
        "processing_time_ms": metrics.get("processing_time_ms"),
        "precision": metrics.get("matching_precision"),
        "recall": metrics.get("matching_recall"),
        "false_matches": metrics.get("false_matches"),
    }


def write_csv(path, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    if not rows:
        return
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--sizes", default="1,10,50,200",
        help="comma-separated static component counts",
    )
    parser.add_argument("--trials", type=int, default=10)
    parser.add_argument("--real-trials", type=int, default=10)
    parser.add_argument("--out", default=str(RAW))
    args = parser.parse_args(argv)

    out_dir = Path(args.out).resolve()
    fixtures_dir = out_dir / "fixtures"
    fixtures_dir.mkdir(parents=True, exist_ok=True)
    sizes = [int(item) for item in args.sizes.split(",") if item.strip()]
    rows = []
    metadata = {
        "started_at": lib.utc_now(),
        "sizes": sizes,
        "trials": args.trials,
        "real_trials": args.real_trials,
    }

    # Fixed Phase 3 controlled fixture: correctness reference once.
    controlled = out_dir / "controlled.json"
    controlled_run = run_correlation(
        REPO / "tests/phase3/fixtures/static_enriched.json",
        REPO / "tests/phase3/fixtures/runtime_controlled.jsonl",
        controlled,
        ground_truth=REPO / "tests/phase3/fixtures/ground_truth_controlled.json",
    )
    metadata["controlled"] = {
        "wall_ms": controlled_run["wall_ms"],
        "cpu_s": controlled_run["cpu_s"],
        "maxrss_kb": controlled_run["maxrss_kb"],
        "returncode": controlled_run["returncode"],
        **summarise(controlled_run["document"]),
        "ground_truth": controlled_run["document"].get("ground_truth"),
    }
    print(
        f"  controlled wall={controlled_run['wall_ms']:.2f}ms "
        f"pairs={metadata['controlled'].get('matched')}",
        flush=True,
    )

    for components in sizes:
        static_path, runtime_path = write_fixtures(components, fixtures_dir)
        for trial in range(1, args.trials + 1):
            output = out_dir / f"result-{components:05d}-{trial:02d}.json"
            result = run_correlation(static_path, runtime_path, output)
            summary = summarise(result["document"])
            rows.append(
                {
                    "stage": "scaling",
                    "components": components,
                    "events": components * 3,
                    "trial": trial,
                    "wall_ms": round(result["wall_ms"], 6),
                    "cpu_s": round(result["cpu_s"], 6),
                    "maxrss_kb": result["maxrss_kb"],
                    "processing_time_ms": summary.get("processing_time_ms"),
                    "findings": summary.get("findings"),
                    "matched": summary.get("matched"),
                    "precision": summary.get("precision"),
                    "recall": summary.get("recall"),
                    "false_matches": summary.get("false_matches"),
                    "returncode": result["returncode"],
                }
            )
            output.unlink(missing_ok=True)
        subset = [row for row in rows if row["components"] == components]
        median = statistics.median(row["wall_ms"] for row in subset)
        print(
            f"  scale {components:4d} comps {components * 3:6d} events "
            f"median={median:8.2f}ms",
            flush=True,
        )

    # Real Phase 6B events.
    real_events = BENCH / "raw" / "real_events.ndjson"
    if not real_events.exists():
        raise SystemExit(
            f"missing {real_events}; run run_bench.py first to capture real events"
        )
    real_static_path = out_dir / "static-real.json"
    real_static_path.write_text(
        json.dumps(real_static(), indent=2) + "\n", encoding="utf-8"
    )
    for trial in range(1, args.real_trials + 1):
        output = out_dir / f"result-real-{trial:02d}.json"
        result = run_correlation(real_static_path, real_events, output)
        summary = summarise(result["document"])
        rows.append(
            {
                "stage": "real_phase6b",
                "components": 1,
                "events": sum(
                    1
                    for line in real_events.read_text().splitlines()
                    if line.strip()
                ),
                "trial": trial,
                "wall_ms": round(result["wall_ms"], 6),
                "cpu_s": round(result["cpu_s"], 6),
                "maxrss_kb": result["maxrss_kb"],
                "processing_time_ms": summary.get("processing_time_ms"),
                "findings": summary.get("findings"),
                "matched": summary.get("matched"),
                "precision": summary.get("precision"),
                "recall": summary.get("recall"),
                "false_matches": summary.get("false_matches"),
                "returncode": result["returncode"],
            }
        )
        output.unlink(missing_ok=True)
    print(
        f"  real events stage complete: {args.real_trials} trials",
        flush=True,
    )

    write_csv(out_dir / "trials.csv", rows)
    metadata["finished_at"] = lib.utc_now()
    lib.write_json(out_dir / "summary.json", metadata)
    return 0


if __name__ == "__main__":
    sys.exit(main())
