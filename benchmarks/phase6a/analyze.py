#!/usr/bin/env python3
"""Phase 6A statistical analysis.

Reads the raw paired-trial CSVs produced by ``run_bench.py`` and
``bench_bridge.py`` and writes a machine-readable ``analysis.json`` plus a
Markdown summary. Nothing here invents sample counts: every statistic reports
the number of observations it was computed from, and paired comparisons only
use pairs where both modes produced a row.
"""

import argparse
import csv
import json
import math
import statistics
from pathlib import Path

BENCH = Path(__file__).resolve().parent


def read_csv(path):
    if not path.exists():
        return []
    with path.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def as_float(value):
    if value in (None, "", "None"):
        return None
    try:
        return float(value)
    except ValueError:
        return None


def as_int(value):
    if value in (None, "", "None"):
        return None
    try:
        return int(float(value))
    except ValueError:
        return None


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
    clean = [float(value) for value in values if value is not None]
    if not clean:
        return {"count": 0}
    result = {
        "count": len(clean),
        "mean": statistics.fmean(clean),
        "median": statistics.median(clean),
        "stdev": statistics.stdev(clean) if len(clean) > 1 else 0.0,
        "min": min(clean),
        "max": max(clean),
        "p95": percentile(clean, 0.95),
    }
    return result


def rounded(document, digits=6):
    if isinstance(document, dict):
        return {key: rounded(value, digits) for key, value in document.items()}
    if isinstance(document, list):
        return [rounded(value, digits) for value in document]
    if isinstance(document, float):
        return round(document, digits)
    return document


def by_workload_mode(rows):
    grouped = {}
    for row in rows:
        key = (row["workload"], row["mode"])
        grouped.setdefault(key, []).append(row)
    return grouped


def summarise_workloads(rows, event_rows):
    grouped = by_workload_mode(rows)
    workloads = sorted({row["workload"] for row in rows})
    summary = {}

    for workload in workloads:
        entry = {"modes": {}, "paired": {}}
        for mode in ("baseline", "agent"):
            mode_rows = grouped.get((workload, mode), [])
            if not mode_rows:
                continue
            elapsed = [as_float(row["elapsed_s"]) for row in mode_rows]
            user = [as_float(row["cpu_user_s"]) for row in mode_rows]
            system = [as_float(row["cpu_sys_s"]) for row in mode_rows]
            rss = [as_float(row["maxrss_kb"]) for row in mode_rows]
            agent_cpu = [as_float(row["agent_cpu_s"]) for row in mode_rows]
            agent_rss = [as_float(row["agent_rss_kb"]) for row in mode_rows]
            observed = [as_int(row["observed_events"]) for row in mode_rows]
            expected = [as_int(row["expected_events"]) for row in mode_rows]

            mode_summary = {
                "trials": len(mode_rows),
                "elapsed_s": describe(elapsed),
                "cpu_user_s": describe(user),
                "cpu_sys_s": describe(system),
                "cpu_total_s": describe(
                    [
                        (user_value or 0.0) + (system_value or 0.0)
                        for user_value, system_value in zip(user, system)
                    ]
                ),
                "maxrss_kb": describe(rss),
                "agent_cpu_s": describe(agent_cpu),
                "agent_rss_kb": describe(agent_rss),
                "observed_events": describe(observed),
                "expected_events": describe(expected),
            }

            if mode == "agent":
                latencies = [
                    as_float(row["latency_ns"])
                    for row in event_rows
                    if row.get("workload") == workload
                    and row.get("mode") == mode
                    and row.get("latency_ns") not in (None, "", "None")
                ]
                latencies_ms = [value / 1e6 for value in latencies]
                loss_values = [as_int(row["event_loss"]) for row in mode_rows]
                if any(value is not None for value in expected):
                    expected_total = sum(
                        value for value in expected if value is not None
                    )
                    loss_total = sum(
                        value for value in loss_values if value is not None
                    )
                    loss_rate = (
                        loss_total / expected_total if expected_total else 0.0
                    )
                else:
                    # Workloads with no fixed event count (TLS) report
                    # observed events but not a loss rate.
                    expected_total = None
                    loss_total = None
                    loss_rate = None
                observed_total = sum(value for value in observed if value)
                throughput = [
                    as_float(row["event_throughput_per_s"]) for row in mode_rows
                ]
                negative = sum(as_int(row["negative_latencies"]) or 0 for row in mode_rows)
                mode_summary.update(
                    {
                        "expected_events_total": expected_total,
                        "observed_events_total": observed_total,
                        "event_loss_total": loss_total,
                        "event_loss_rate": loss_rate,
                        "event_throughput_per_s": describe(throughput),
                        "event_latency_ms": describe(latencies_ms),
                        "event_latency_p50_ms": percentile(latencies_ms, 0.50),
                        "event_latency_p95_ms": percentile(latencies_ms, 0.95),
                        "event_latency_p99_ms": percentile(latencies_ms, 0.99),
                        "negative_latencies": negative,
                    }
                )

            entry["modes"][mode] = mode_summary

        baseline_by_pair = {
            as_int(row["pair"]): row
            for row in grouped.get((workload, "baseline"), [])
        }
        agent_by_pair = {
            as_int(row["pair"]): row for row in grouped.get((workload, "agent"), [])
        }
        shared_pairs = sorted(set(baseline_by_pair) & set(agent_by_pair))
        deltas = []
        ratios = []
        pair_rows = []
        for pair in shared_pairs:
            baseline = as_float(baseline_by_pair[pair]["elapsed_s"])
            agent = as_float(agent_by_pair[pair]["elapsed_s"])
            if baseline is None or agent is None:
                continue
            delta = agent - baseline
            deltas.append(delta)
            if baseline:
                ratios.append(agent / baseline - 1.0)
            pair_rows.append(
                {
                    "pair": pair,
                    "baseline_s": baseline,
                    "agent_s": agent,
                    "delta_s": delta,
                    "overhead_percent": (delta / baseline * 100.0)
                    if baseline
                    else None,
                }
            )
        if deltas:
            entry["paired"] = {
                "pairs": len(deltas),
                "delta_s": describe(deltas),
                "overhead_ratio": describe(ratios),
                "overhead_percent": describe([value * 100.0 for value in ratios]),
                "pairs_detail": pair_rows,
            }
        summary[workload] = entry
    return summary


def summarise_bridge(trials, direct_posts, direct_summary):
    if not trials:
        return {}
    grouped = by_workload_mode(trials)
    result = {"modes": {}, "paired": {}}
    for mode in ("baseline", "agent"):
        mode_rows = grouped.get(("bridge_replay", mode), [])
        if not mode_rows:
            continue
        elapsed = [as_float(row["elapsed_s"]) for row in mode_rows]
        throughput = [as_float(row["throughput_events_s"]) for row in mode_rows]
        rows = [as_int(row["db_rows"]) for row in mode_rows]
        loss = [as_int(row["event_loss"]) for row in mode_rows]
        dashboard_cpu = [as_float(row["dashboard_cpu_s"]) for row in mode_rows]
        result["modes"][mode] = {
            "trials": len(mode_rows),
            "events": describe([as_int(row["events"]) for row in mode_rows]),
            "db_rows": describe(rows),
            "event_loss": describe(loss),
            "elapsed_s": describe(elapsed),
            "throughput_events_s": describe(throughput),
            "dashboard_cpu_s": describe(dashboard_cpu),
        }

    baseline_by_pair = {
        as_int(row["pair"]): row for row in grouped.get(("bridge_replay", "baseline"), [])
    }
    agent_by_pair = {
        as_int(row["pair"]): row for row in grouped.get(("bridge_replay", "agent"), [])
    }
    pairs = sorted(set(baseline_by_pair) & set(agent_by_pair))
    throughput_ratios = []
    for pair in pairs:
        baseline = as_float(baseline_by_pair[pair]["throughput_events_s"])
        agent = as_float(agent_by_pair[pair]["throughput_events_s"])
        if baseline and agent:
            throughput_ratios.append(agent / baseline - 1.0)
    result["paired"] = {
        "pairs": len(pairs),
        "throughput_ratio": describe(throughput_ratios),
        "throughput_percent": describe([value * 100.0 for value in throughput_ratios]),
    }

    if direct_summary:
        result["direct_ingest"] = direct_summary
    if direct_posts:
        latencies = [as_float(row["latency_ms"]) for row in direct_posts]
        result["direct_ingest"]["latency_ms_recomputed"] = describe(latencies)
        result["direct_ingest"]["posts_observed"] = len(direct_posts)
    return result


def markdown(summary, bridge, environment):
    lines = ["# Phase 6A analysis", ""]
    if environment:
        lines += [
            f"- Kernel: `{environment.get('uname', {}).get('stdout', 'unknown')}`",
            f"- CPU: {environment.get('cpu', {}).get('model')} "
            f"({environment.get('cpu', {}).get('logical_cpus')} logical)",
            f"- OpenSSL: `{environment.get('openssl', {}).get('version', {}).get('stdout', 'unknown')}`",
            "",
        ]
    lines += [
        "| workload | mode | trials | median s | mean s | stdev s | p95 s |",
        "|---|---|---:|---:|---:|---:|---:|",
    ]
    for workload, entry in summary.items():
        for mode, data in entry["modes"].items():
            stats = data["elapsed_s"]
            lines.append(
                f"| {workload} | {mode} | {stats['count']} | "
                f"{stats['median']:.6f} | {stats['mean']:.6f} | "
                f"{stats['stdev']:.6f} | {stats['p95']:.6f} |"
            )
    lines += ["", "## Paired overhead", ""]
    lines += [
        "| workload | pairs | median delta s | median overhead % | p95 overhead % |",
        "|---|---:|---:|---:|---:|",
    ]
    for workload, entry in summary.items():
        paired = entry.get("paired") or {}
        if not paired:
            continue
        lines.append(
            f"| {workload} | {paired['pairs']} | "
            f"{paired['delta_s']['median']:.6f} | "
            f"{paired['overhead_percent']['median']:.3f} | "
            f"{paired['overhead_percent']['p95']:.3f} |"
        )
    lines += ["", "## Agent coverage and latency", ""]
    lines += [
        "| workload | expected | observed | loss | loss % | latency p50 ms | p95 ms | p99 ms |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for workload, entry in summary.items():
        data = entry["modes"].get("agent")
        if not data or "expected_events_total" not in data:
            continue

        def fmt(value, digits=3):
            return "n/a" if value is None else f"{value:.{digits}f}"

        expected = data["expected_events_total"]
        loss = data["event_loss_total"]
        loss_rate = data["event_loss_rate"]
        lines.append(
            f"| {workload} | {'n/a' if expected is None else expected} | "
            f"{data['observed_events_total']} | "
            f"{'n/a' if loss is None else loss} | "
            f"{'n/a' if loss_rate is None else f'{100.0 * loss_rate:.3f}'} | "
            f"{fmt(data['event_latency_p50_ms'])} | "
            f"{fmt(data['event_latency_p95_ms'])} | "
            f"{fmt(data['event_latency_p99_ms'])} |"
        )
    if bridge:
        lines += ["", "## Bridge and dashboard", ""]
        for mode, data in bridge["modes"].items():
            lines.append(
                f"- {mode}: {data['trials']} trials, "
                f"median {data['throughput_events_s']['median']:.1f} events/s, "
                f"median {data['elapsed_s']['median']:.3f} s, "
                f"loss {data['event_loss']['median']:.0f}"
            )
        paired = bridge.get("paired") or {}
        if paired:
            lines.append(
                f"- paired throughput change: "
                f"{paired['throughput_percent']['median']:.3f}% median over "
                f"{paired['pairs']} pairs"
            )
        direct = bridge.get("direct_ingest") or {}
        if direct:
            lines.append(
                f"- direct ingest: {direct.get('posts')} posts, "
                f"median {direct.get('latency_median_ms'):.3f} ms, "
                f"p95 {direct.get('latency_p95_ms'):.3f} ms, "
                f"{direct.get('throughput_posts_s'):.1f} posts/s"
            )
    lines.append("")
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--raw", default=str(BENCH / "raw"))
    parser.add_argument("--out", default=None)
    args = parser.parse_args(argv)

    raw = Path(args.raw)
    out = Path(args.out) if args.out else raw

    trials = read_csv(raw / "trials.csv")
    event_rows = read_csv(raw / "event_latencies.csv")
    bridge_trials = read_csv(raw / "bridge" / "trials.csv")
    direct_posts = read_csv(raw / "bridge" / "direct_posts.csv")
    direct_summary_path = raw / "bridge" / "direct_summary.json"
    direct_summary = (
        json.loads(direct_summary_path.read_text(encoding="utf-8"))
        if direct_summary_path.exists()
        else {}
    )
    environment_path = raw / "environment.json"
    environment = (
        json.loads(environment_path.read_text(encoding="utf-8"))
        if environment_path.exists()
        else {}
    )

    summary = {
        "environment": {
            "uname": environment.get("uname", {}).get("stdout"),
            "cpu_model": environment.get("cpu", {}).get("model"),
            "logical_cpus": environment.get("cpu", {}).get("logical_cpus"),
            "openssl": environment.get("openssl", {}).get("version", {}).get("stdout"),
            "k3s": environment.get("k3s", {}).get("stdout"),
        },
        "trial_rows": len(trials),
        "event_rows": len(event_rows),
        "workloads": summarise_workloads(trials, event_rows),
        "bridge": summarise_bridge(bridge_trials, direct_posts, direct_summary),
    }
    summary = rounded(summary)

    out.mkdir(parents=True, exist_ok=True)
    (out / "analysis.json").write_text(
        json.dumps(summary, indent=2) + "\n", encoding="utf-8"
    )
    (out / "summary.md").write_text(
        markdown(summary["workloads"], summary["bridge"], environment),
        encoding="utf-8",
    )
    print(f"wrote {out / 'analysis.json'}")
    print(f"wrote {out / 'summary.md'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
