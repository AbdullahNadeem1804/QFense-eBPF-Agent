#!/usr/bin/env python3
"""Run the Phase 3 controlled and baseline evaluations.

The controlled dataset measures identity matching, version/algorithm drift and
ambiguity handling. The baseline dataset measures what happens with the real
QFense-CBOM-Scanner output, which currently has no version or runtime identity.

Run from the repository root:

    python3 tests/phase3/evaluate.py

It writes docs/evidence/phase3-metrics.json and prints a short summary.
"""

import argparse
import json
import pathlib
import statistics
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import correlation  # noqa: E402

FIXTURES = pathlib.Path(__file__).resolve().parent / "fixtures"
DEFAULT_OUTPUT = ROOT / "docs" / "evidence" / "phase3-metrics.json"


def _run(static, runtime, ground_truth, repetitions=5, **kwargs):
    results = []
    for _ in range(repetitions):
        results.append(
            correlation.correlate(
                static_path=static,
                runtime_path=runtime,
                ground_truth=ground_truth,
                **kwargs,
            )
        )
    result = results[-1]
    timings = [
        item["metrics"]["processing_time_ms"] for item in results
    ]
    return result, {
        "runs": timings,
        "median_ms": round(statistics.median(timings), 3),
        "min_ms": round(min(timings), 3),
        "max_ms": round(max(timings), 3),
    }


def evaluate_all(repetitions=5, write=False, output=None):
    controlled, controlled_processing = _run(
        FIXTURES / "static_enriched.json",
        FIXTURES / "runtime_controlled.jsonl",
        FIXTURES / "ground_truth_controlled.json",
        repetitions=repetitions,
        window_start_ns=1000,
        window_end_ns=2000,
    )
    baseline, baseline_processing = _run(
        FIXTURES / "static_scanner_baseline.json",
        FIXTURES / "runtime_baseline.jsonl",
        FIXTURES / "ground_truth_baseline.json",
        repetitions=repetitions,
    )
    report = {
        "generated_at": correlation._utc_now(),
        "engine_schema": correlation.SCHEMA_VERSION,
        "controlled": {
            "description": (
                "Synthetic enriched inventory with explicit library, pod and "
                "container identity plus known drift cases."
            ),
            "inputs": controlled["inputs"],
            "monitoring_window": controlled["monitoring_window"],
            "summary": controlled["summary"],
            "metrics": controlled["metrics"],
            "ground_truth": controlled["ground_truth"],
            "processing": controlled_processing,
        },
        "baseline": {
            "description": (
                "Real QFense-CBOM-Scanner output. It has algorithm names and "
                "source locations but no versions or runtime identity."
            ),
            "inputs": baseline["inputs"],
            "monitoring_window": baseline["monitoring_window"],
            "summary": baseline["summary"],
            "metrics": baseline["metrics"],
            "ground_truth": baseline["ground_truth"],
            "processing": baseline_processing,
        },
    }
    report["headline"] = {
        "controlled_precision": controlled["metrics"]["matching_precision"],
        "controlled_recall": controlled["metrics"]["matching_recall"],
        "controlled_false_matches": controlled["metrics"]["false_matches"],
        "controlled_unresolved_rate": controlled["metrics"]["unresolved_rate"],
        "baseline_precision": baseline["metrics"]["matching_precision"],
        "baseline_recall": baseline["metrics"]["matching_recall"],
        "baseline_false_matches": baseline["metrics"]["false_matches"],
        "baseline_unresolved_rate": baseline["metrics"]["unresolved_rate"],
    }
    if write:
        path = pathlib.Path(output) if output else DEFAULT_OUTPUT
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", default=str(DEFAULT_OUTPUT))
    parser.add_argument("--repetitions", type=int, default=5)
    args = parser.parse_args(argv)
    report = evaluate_all(
        repetitions=args.repetitions, write=True, output=args.output
    )
    print(json.dumps(report["headline"], indent=2))
    print(f"metrics written to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
