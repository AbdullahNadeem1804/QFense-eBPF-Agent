#!/usr/bin/env python3
"""Turn Phase 6B raw CSVs into a compact markdown and JSON analysis.

No value is adjusted or smoothed. Percentages are paired (agent - baseline) /
baseline for the same pair. Workloads whose event counts differ from Phase 6A
are labelled as such and are never presented as a direct improvement.
"""

import csv
import json
import statistics
import sys
from pathlib import Path

BENCH = Path(__file__).resolve().parent
RAW = BENCH / "raw"
OUT = RAW


def read_csv(path):
    try:
        with path.open(newline="", encoding="utf-8") as handle:
            return list(csv.DictReader(handle))
    except OSError:
        return []


def number(value):
    if value in (None, ""):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def percentile(values, fraction):
    ordered = sorted(values)
    if not ordered:
        return None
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
        return {"n": 0}
    return {
        "n": len(clean),
        "median": statistics.median(clean),
        "mean": statistics.fmean(clean),
        "stdev": statistics.stdev(clean) if len(clean) > 1 else 0.0,
        "p95": percentile(clean, 0.95),
        "min": min(clean),
        "max": max(clean),
    }


def fmt(value, digits=3):
    if value is None:
        return "n/a"
    if isinstance(value, int):
        return str(value)
    return f"{value:.{digits}f}"


def workload_table(rows, fields):
    grouped = {}
    for row in rows:
        grouped.setdefault((row["workload"], row["mode"]), []).append(row)
    lines = [
        "| workload | mode | trials | median s | mean s | stdev s | p95 s |",
        "|---|---|---:|---:|---:|---:|---:|",
    ]
    for (workload, mode), subset in sorted(grouped.items()):
        stats = describe(number(row["elapsed_s"]) for row in subset)
        lines.append(
            f"| {workload} | {mode} | {stats['n']} | "
            f"{fmt(stats.get('median'), 6)} | {fmt(stats.get('mean'), 6)} | "
            f"{fmt(stats.get('stdev'), 6)} | {fmt(stats.get('p95'), 6)} |"
        )
    return "\n".join(lines)


def paired_table(rows):
    pairs = {}
    for row in rows:
        pairs.setdefault((row["workload"], row["pair"]), {})[row["mode"]] = row
    grouped = {}
    for (workload, _), pair in pairs.items():
        if "baseline" not in pair or "agent" not in pair:
            continue
        baseline = number(pair["baseline"]["elapsed_s"])
        agent = number(pair["agent"]["elapsed_s"])
        if baseline is None or agent is None or baseline <= 0:
            continue
        grouped.setdefault(workload, []).append(
            {
                "delta": agent - baseline,
                "overhead_pct": (agent - baseline) / baseline * 100.0,
            }
        )
    lines = [
        "| workload | pairs | median delta s | median overhead % | "
        "p95 overhead % | overhead stdev % |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    summary = {}
    for workload, items in sorted(grouped.items()):
        deltas = [item["delta"] for item in items]
        overheads = [item["overhead_pct"] for item in items]
        stats = describe(overheads)
        summary[workload] = {
            "pairs": len(items),
            "median_delta_s": statistics.median(deltas),
            "median_overhead_pct": stats["median"],
            "p95_overhead_pct": stats["p95"],
            "overhead_stdev_pct": stats["stdev"],
        }
        lines.append(
            f"| {workload} | {len(items)} | "
            f"{fmt(statistics.median(deltas), 6)} | "
            f"{fmt(stats['median'])} | {fmt(stats['p95'])} | "
            f"{fmt(stats['stdev'])} |"
        )
    return "\n".join(lines), summary


def coverage_table(rows):
    agent = [row for row in rows if row["mode"] == "agent"]
    grouped = {}
    for row in agent:
        grouped.setdefault(row["workload"], []).append(row)
    lines = [
        "| workload | expected | observed | loss | loss % | drops | "
        "throughput ev/s | p50 ms | p95 ms | p99 ms |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    summary = {}
    for workload, subset in sorted(grouped.items()):
        expected = int(float(subset[0]["expected_events"]))
        observed = sum(int(float(row["observed_events"])) for row in subset)
        loss = sum(int(float(row["event_loss"] or 0)) for row in subset)
        drops = sum(
            int(float(row["ringbuf_drops"]))
            for row in subset
            if row["ringbuf_drops"] not in (None, "")
        )
        throughput = describe(
            number(row["event_throughput_per_s"]) for row in subset
        )
        p50 = describe(number(row["latency_p50_ms"]) for row in subset)
        p95 = describe(number(row["latency_p95_ms"]) for row in subset)
        p99 = describe(number(row["latency_p99_ms"]) for row in subset)
        total_expected = expected * len(subset)
        summary[workload] = {
            "trials": len(subset),
            "expected_per_trial": expected,
            "observed_total": observed,
            "loss_total": loss,
            "drops_total": drops,
            "throughput_median": throughput.get("median"),
            "p50_ms_median": p50.get("median"),
            "p95_ms_median": p95.get("median"),
            "p99_ms_median": p99.get("median"),
        }
        lines.append(
            f"| {workload} | {total_expected} | {observed} | {loss} | "
            f"{fmt(loss / total_expected * 100 if total_expected else None)} | "
            f"{drops} | {fmt(throughput.get('median'))} | "
            f"{fmt(p50.get('median'))} | {fmt(p95.get('median'))} | "
            f"{fmt(p99.get('median'))} |"
        )
    return "\n".join(lines), summary


def resource_table(rows):
    agent = [row for row in rows if row["mode"] == "agent"]
    grouped = {}
    for row in agent:
        grouped.setdefault(row["workload"], []).append(row)
    lines = [
        "| workload | events/trial | workload CPU s | loader CPU s | "
        "loader RSS kB | workload CPU µs/event | loader CPU µs/event |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    summary = {}
    for workload, subset in sorted(grouped.items()):
        events = statistics.median(
            int(float(row["observed_events"])) for row in subset
        )
        workload_cpu = describe(
            (number(row["cpu_user_s"]) or 0) + (number(row["cpu_sys_s"]) or 0)
            for row in subset
        )
        loader_cpu = describe(number(row["agent_cpu_s"]) for row in subset)
        rss = describe(number(row["agent_rss_kb"]) for row in subset)
        # Loader CPU for a container lifecycle run includes scanning, attach,
        # container start and container stop. Dividing that by workload events
        # would describe the harness, not per-event instrumentation cost.
        container_run = any(
            row.get("container_startup_s") not in (None, "")
            for row in subset
        )
        per_event_loader = None
        if not container_run and events >= 500:
            per_event_loader = (loader_cpu.get("median") or 0) * 1e6 / events
        summary[workload] = {
            "events_median": events,
            "workload_cpu_s_median": workload_cpu.get("median"),
            "loader_cpu_s_median": loader_cpu.get("median"),
            "loader_rss_kb_median": rss.get("median"),
            "loader_cpu_per_event_meaningful": per_event_loader is not None,
        }
        lines.append(
            f"| {workload} | {events} | {fmt(workload_cpu.get('median'), 6)} | "
            f"{fmt(loader_cpu.get('median'), 6)} | {fmt(rss.get('median'), 1)} | "
            f"{fmt((workload_cpu.get('median') or 0) * 1e6 / events if events else None, 3)} | "
            f"{fmt(per_event_loader, 3)} |"
        )
    return "\n".join(lines), summary


def lifecycle_table(rows):
    agent = [row for row in rows if row["mode"] == "agent"]
    grouped = {}
    for row in agent:
        grouped.setdefault(row["workload"], []).append(row)
    lines = [
        "| workload | agent start-to-attach s | stop-to-exit s | "
        "container start s | container stop s |",
        "|---|---:|---:|---:|---:|",
    ]
    summary = {}
    for workload, subset in sorted(grouped.items()):
        setup = describe(number(row["agent_start_s"]) for row in subset)
        cleanup = describe(number(row["cleanup_s"]) for row in subset)
        startup = describe(
            number(row["container_startup_s"]) for row in subset
        )
        stop = describe(number(row["container_stop_s"]) for row in subset)
        summary[workload] = {
            "agent_start_s_median": setup.get("median"),
            "cleanup_s_median": cleanup.get("median"),
            "container_start_s_median": startup.get("median"),
            "container_stop_s_median": stop.get("median"),
        }
        lines.append(
            f"| {workload} | {fmt(setup.get('median'), 3)} | "
            f"{fmt(cleanup.get('median'), 3)} | "
            f"{fmt(startup.get('median'), 3)} | "
            f"{fmt(stop.get('median'), 3)} |"
        )
    return "\n".join(lines), summary


def ingest_analysis():
    replay = read_csv(RAW / "ingest" / "replay_trials.csv")
    high = read_csv(RAW / "ingest" / "high_volume.csv")
    recovery = read_csv(RAW / "ingest" / "recovery.csv")
    direct = read_csv(RAW / "ingest" / "direct_posts.csv")
    summary = {}
    if replay:
        grouped = {}
        for row in replay:
            grouped.setdefault(row["mode"], []).append(row)
        summary["replay"] = {
            mode: {
                "trials": len(subset),
                "median_elapsed_s": statistics.median(
                    float(row["elapsed_s"]) for row in subset
                ),
                "median_throughput": statistics.median(
                    float(row["throughput_events_s"]) for row in subset
                ),
                "loss_total": sum(int(row["event_loss"]) for row in subset),
                "median_dashboard_cpu_s": statistics.median(
                    float(row["dashboard_cpu_s"] or 0) for row in subset
                ),
                "median_dashboard_rss_kb": statistics.median(
                    int(row["dashboard_rss_kb"] or 0) for row in subset
                ),
            }
            for mode, subset in grouped.items()
        }
    if high:
        summary["high_volume"] = {
            "trials": len(high),
            "events": int(high[0]["events"]),
            "median_elapsed_s": statistics.median(
                float(row["elapsed_s"]) for row in high
            ),
            "median_throughput": statistics.median(
                float(row["throughput_events_s"]) for row in high
            ),
            "loss_total": sum(int(row["event_loss"]) for row in high),
            "median_dashboard_cpu_s": statistics.median(
                float(row["dashboard_cpu_s"] or 0) for row in high
            ),
            "median_dashboard_rss_kb": statistics.median(
                int(row["dashboard_rss_kb"] or 0) for row in high
            ),
        }
    if recovery:
        summary["recovery"] = {
            "trials": len(recovery),
            "median_spooled": statistics.median(
                int(row["spooled_events"]) for row in recovery
            ),
            "median_spool_bytes": statistics.median(
                int(row["spool_bytes"]) for row in recovery
            ),
            "median_recovery_s": statistics.median(
                float(row["recovery_elapsed_s"]) for row in recovery
            ),
            "median_recovery_throughput": statistics.median(
                float(row["recovery_throughput_events_s"]) for row in recovery
            ),
            "loss_total": sum(int(row["event_loss"]) for row in recovery),
            "remaining_total": sum(
                int(row["remaining_spool_events"]) for row in recovery
            ),
        }
    if direct:
        latencies = [float(row["latency_ms"]) for row in direct]
        summary["direct"] = {
            "posts": len(latencies),
            "median_ms": statistics.median(latencies),
            "p95_ms": percentile(latencies, 0.95),
            "p99_ms": percentile(latencies, 0.99),
            "max_ms": max(latencies),
        }
    try:
        sse = json.loads((RAW / "ingest" / "summary.json").read_text())
        summary["sse_slow"] = sse.get("sse_slow")
        summary["sse_burst"] = sse.get("sse_burst")
    except (OSError, ValueError):
        pass
    return summary


def correlation_analysis():
    rows = read_csv(RAW / "correlation" / "trials.csv")
    if not rows:
        return {}
    grouped = {}
    for row in rows:
        if row["stage"] == "scaling":
            grouped.setdefault(int(row["components"]), []).append(row)
    summary = {"scaling": {}}
    for components, subset in sorted(grouped.items()):
        summary["scaling"][components] = {
            "trials": len(subset),
            "events": int(subset[0]["events"]),
            "median_wall_ms": statistics.median(
                float(row["wall_ms"]) for row in subset
            ),
            "median_processing_ms": statistics.median(
                float(row["processing_time_ms"]) for row in subset
            ),
            "median_cpu_s": statistics.median(
                float(row["cpu_s"]) for row in subset
            ),
            "median_rss_kb": statistics.median(
                int(row["maxrss_kb"]) for row in subset
            ),
            "matched_median": statistics.median(
                int(row["matched"] or 0) for row in subset
            ),
        }
    real = [row for row in rows if row["stage"] == "real_phase6b"]
    if real:
        summary["real"] = {
            "trials": len(real),
            "events": int(real[0]["events"]),
            "median_wall_ms": statistics.median(
                float(row["wall_ms"]) for row in real
            ),
            "median_processing_ms": statistics.median(
                float(row["processing_time_ms"]) for row in real
            ),
            "matched_median": statistics.median(
                int(row["matched"] or 0) for row in real
            ),
            "findings_median": statistics.median(
                int(row["findings"] or 0) for row in real
            ),
        }
    try:
        document = json.loads((RAW / "correlation" / "summary.json").read_text())
        summary["controlled"] = document.get("controlled")
    except (OSError, ValueError):
        pass
    return summary


def main():
    trials = read_csv(RAW / "trials.csv")
    if not trials:
        raise SystemExit(f"missing {RAW / 'trials.csv'}")
    run_meta = {}
    try:
        run_meta = json.loads((RAW / "run.json").read_text())
    except (OSError, ValueError):
        pass

    workload_md = workload_table(trials, None)
    paired_md, paired = paired_table(trials)
    coverage_md, coverage = coverage_table(trials)
    resource_md, resource = resource_table(trials)
    lifecycle_md, lifecycle = lifecycle_table(trials)
    ingest = ingest_analysis()
    correlation = correlation_analysis()

    analysis = {
        "run": run_meta,
        "workloads": {
            key: describe(
                number(row["elapsed_s"])
                for row in trials
                if row["workload"] == key and row["mode"] == "agent"
            )
            for key in sorted({row["workload"] for row in trials})
        },
        "paired": paired,
        "coverage": coverage,
        "resources": resource,
        "lifecycle": lifecycle,
        "ingest": ingest,
        "correlation": correlation,
    }
    (OUT / "analysis.json").write_text(
        json.dumps(analysis, indent=2) + "\n", encoding="utf-8"
    )

    lines = [
        "# Phase 6B analysis",
        "",
        f"- Generated: {run_meta.get('finished_at', 'n/a')}",
        f"- Trials: {len(trials)}",
        f"- Git commit: `{run_meta.get('git_commit', 'n/a')}`",
        "",
        "## Workload elapsed time",
        "",
        workload_md,
        "",
        "## Paired overhead",
        "",
        paired_md,
        "",
        "## Coverage, throughput and observation latency",
        "",
        coverage_md,
        "",
        "## Resources",
        "",
        resource_md,
        "",
        "`loader CPU µs/event` is shown only for non-container runs with at "
        "least 500 events. Container lifecycle runs include scanning, attach, "
        "container start and container stop in the loader CPU delta, so a "
        "per-event quotient would describe the harness rather than probe cost.",
        "",
        "## Lifecycle",
        "",
        lifecycle_md,
        "",
    ]

    if ingest:
        lines.extend(["## Ingestion", ""])
        replay = ingest.get("replay", {})
        for mode in ("baseline", "agent"):
            item = replay.get(mode)
            if item:
                lines.append(
                    f"- bridge replay {mode}: {item['trials']} trials, "
                    f"median {item['median_elapsed_s']:.3f} s, "
                    f"{item['median_throughput']:.1f} events/s, "
                    f"loss {item['loss_total']}, "
                    f"dashboard CPU {item['median_dashboard_cpu_s']:.3f} s, "
                    f"RSS {item['median_dashboard_rss_kb']} kB"
                )
        high = ingest.get("high_volume")
        if high:
            lines.append(
                f"- high-volume replay: {high['trials']} trials × "
                f"{high['events']} events, median {high['median_elapsed_s']:.3f} s, "
                f"{high['median_throughput']:.1f} events/s, "
                f"loss {high['loss_total']}, "
                f"dashboard CPU {high['median_dashboard_cpu_s']:.3f} s, "
                f"RSS {high['median_dashboard_rss_kb']} kB"
            )
        direct = ingest.get("direct")
        if direct:
            lines.append(
                f"- direct POST: {direct['posts']} posts, "
                f"median {direct['median_ms']:.3f} ms, "
                f"p95 {direct['p95_ms']:.3f} ms, "
                f"p99 {direct['p99_ms']:.3f} ms"
            )
        slow = ingest.get("sse_slow") or {}
        if slow:
            lines.append(
                f"- SSE slow client: {slow.get('received')}/{slow.get('sent')} "
                f"delivered, p50 {fmt(slow.get('p50_ms'))} ms, "
                f"p95 {fmt(slow.get('p95_ms'))} ms"
            )
        burst = ingest.get("sse_burst") or {}
        if burst:
            lines.append(
                f"- SSE burst: {burst.get('received')}/{burst.get('sent')} "
                f"delivered, loss {burst.get('delivery_loss')} "
                f"({fmt((burst.get('delivery_loss_rate') or 0) * 100)}%), "
                f"post throughput {fmt(burst.get('post_throughput_s'))} events/s"
            )
        recovery = ingest.get("recovery")
        if recovery:
            lines.append(
                f"- bridge recovery: {recovery['trials']} trials, "
                f"{fmt(recovery['median_spooled'], 0)} spooled events, "
                f"median {recovery['median_recovery_s']:.3f} s, "
                f"{fmt(recovery['median_recovery_throughput'])} events/s, "
                f"loss {recovery['loss_total']}, "
                f"remaining {recovery['remaining_total']}"
            )
        lines.append("")

    if correlation:
        lines.extend(["## Correlation", ""])
        controlled = correlation.get("controlled") or {}
        lines.append(
            f"- Phase 3 controlled fixture: wall {fmt(controlled.get('wall_ms'))} ms, "
            f"processing {fmt(controlled.get('processing_time_ms'))} ms, "
            f"matched {controlled.get('matched')}, "
            f"precision {fmt(controlled.get('precision'))}, "
            f"recall {fmt(controlled.get('recall'))}"
        )
        for components, item in sorted(
            correlation.get("scaling", {}).items(), key=lambda pair: int(pair[0])
        ):
            lines.append(
                f"- {components} components / {item['events']} events: "
                f"wall {item['median_wall_ms']:.2f} ms, "
                f"processing {item['median_processing_ms']:.2f} ms, "
                f"CPU {item['median_cpu_s']:.3f} s, "
                f"RSS {item['median_rss_kb']} kB, "
                f"matched {item['matched_median']}"
            )
        real = correlation.get("real")
        if real:
            lines.append(
                f"- real Phase 6B events: {real['events']} records, "
                f"wall {real['median_wall_ms']:.2f} ms, "
                f"processing {real['median_processing_ms']:.2f} ms, "
                f"matched {real['matched_median']}, "
                f"findings {real['findings_median']}"
            )
        lines.append("")

    (OUT / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"wrote {OUT / 'summary.md'} and {OUT / 'analysis.json'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
