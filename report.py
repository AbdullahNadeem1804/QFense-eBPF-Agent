#!/usr/bin/env python3
"""Render a client-facing runtime cryptographic inventory report.

The report is generated from the same SQLite store the bridge writes. It is
deliberately dependency-free (standard library only) so it can be run on a
customer laptop or inside a jump host without installing the dashboard stack.

Usage:
    python3 report.py --db qfense.db --out report.html
    python3 report.py --db qfense.db --namespace staging --since 2026-12-01T00:00:00Z
    python3 report.py --db qfense.db --static-cbom static-cbom.json --client "Acme"

The output is a single self-contained HTML file with inline CSS, suitable for
printing to PDF from a browser.
"""

from __future__ import annotations

import argparse
import collections
import datetime as _dt
import html
import json
import os
import sqlite3
import sys
from pathlib import Path

TOOL_NAME = "QFense"
TOOL_VERSION = "1.0.0-rc1"
SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 0}
SEVERITY_LABEL = {
    "CRITICAL": "Critical",
    "HIGH": "High",
    "MEDIUM": "Medium",
    "LOW": "Low",
    "UNKNOWN": "Unassessed",
}
EXPOSURE_LABEL = {
    "shor-vulnerable": "Shor-vulnerable",
    "not-shor-vulnerable": "Not Shor-vulnerable",
    "not-applicable": "Not applicable",
    "unknown": "Unknown",
}


# --------------------------------------------------------------------------
# Data collection
# --------------------------------------------------------------------------


def _columns(conn: sqlite3.Connection) -> set[str]:
    return {row[1] for row in conn.execute("PRAGMA table_info(events)")}


def _parse_assessment(raw) -> dict:
    if not raw:
        return {}
    try:
        value = json.loads(raw)
    except (TypeError, ValueError):
        return {}
    return value if isinstance(value, dict) else {}


def _severity(row: sqlite3.Row, assessment: dict) -> str:
    value = str(assessment.get("severity") or row["risk"] or "UNKNOWN").upper()
    return value if value in SEVERITY_ORDER else "UNKNOWN"


def _workload_resolved(row: sqlite3.Row, assessment: dict) -> bool:
    identity = assessment.get("workload_identity") or {}
    if "workload_resolved" in identity:
        return bool(identity["workload_resolved"])
    namespace = row["namespace"] or "UNRESOLVED"
    return namespace not in {"", "UNRESOLVED", "unknown"}


def collect(db_path: str, namespace: str | None, since: str | None, until: str | None):
    """Read events and aggregate them into the report model."""
    conn = sqlite3.connect(db_path, timeout=10.0)
    conn.row_factory = sqlite3.Row
    try:
        cols = _columns(conn)
        if "observed_at" not in cols:
            raise SystemExit(f"{db_path} does not look like a QFense database")

        where, params = [], []
        if namespace:
            where.append("namespace = ?")
            params.append(namespace)
        if since:
            where.append("observed_at >= ?")
            params.append(since)
        if until:
            where.append("observed_at <= ?")
            params.append(until)
        clause = (" WHERE " + " AND ".join(where)) if where else ""
        rows = list(
            conn.execute(
                f"SELECT * FROM events{clause} ORDER BY observed_at ASC", params
            )
        )
    finally:
        conn.close()

    algorithms: dict[str, dict] = {}
    containers: dict[str, dict] = {}
    severities = collections.Counter()
    recommendations: dict[tuple[str, str], dict] = {}
    unresolved = 0
    first_seen = last_seen = None

    for row in rows:
        assessment = _parse_assessment(row["assessment"])
        algo = assessment.get("algorithm") or {}
        name = str(row["algorithm"] or "Unknown")
        severity = _severity(row, assessment)
        severities[severity] += 1

        if first_seen is None or (row["observed_at"] or "") < first_seen:
            first_seen = row["observed_at"]
        if last_seen is None or (row["observed_at"] or "") > last_seen:
            last_seen = row["observed_at"]

        entry = algorithms.setdefault(
            name,
            {
                "name": name,
                "family": algo.get("family_label") or "Unknown",
                "exposure": algo.get("quantum_exposure") or "unknown",
                "events": 0,
                "containers": set(),
                "severity": "UNKNOWN",
                "recommendation": assessment.get("recommendation") or {},
            },
        )
        entry["events"] += 1
        entry["containers"].add(str(row["container_id"] or "UNRESOLVED"))
        if SEVERITY_ORDER[severity] > SEVERITY_ORDER[entry["severity"]]:
            entry["severity"] = severity
        if not entry["recommendation"] and assessment.get("recommendation"):
            entry["recommendation"] = assessment["recommendation"]

        key = str(row["container_id"] or "UNRESOLVED")
        container = containers.setdefault(
            key,
            {
                "id": key,
                "namespace": row["namespace"] or "UNRESOLVED",
                "pod": row["pod_name"] or "UNRESOLVED",
                "events": 0,
                "algorithms": set(),
                "processes": set(),
                "resolved": False,
                "severity": "UNKNOWN",
            },
        )
        container["events"] += 1
        container["algorithms"].add(name)
        container["processes"].add(str(row["process_name"] or "UNRESOLVED"))
        container["resolved"] = container["resolved"] or _workload_resolved(
            row, assessment
        )
        if SEVERITY_ORDER[severity] > SEVERITY_ORDER[container["severity"]]:
            container["severity"] = severity

        resolved = _workload_resolved(row, assessment)
        if not resolved:
            unresolved += 1

        rec = assessment.get("recommendation") or {}
        if rec.get("summary"):
            rec_key = (str(rec.get("priority") or "medium"), str(rec["summary"]))
            recommendations.setdefault(
                rec_key,
                {
                    "priority": rec_key[0],
                    "summary": rec_key[1],
                    "scope": rec.get("scope") or "",
                    "actions": list(rec.get("actions") or []),
                },
            )

    sample = []
    for row in rows[-15:]:
        sample.append(
            {
                "observed_at": row["observed_at"],
                "event_id": row["event_id"],
                "process": row["process_name"],
                "algorithm": row["algorithm"],
                "container": row["container_id"],
                "namespace": row["namespace"],
                "severity": _severity(row, _parse_assessment(row["assessment"])),
            }
        )

    return {
        "rows": rows,
        "events": len(rows),
        "algorithms": algorithms,
        "containers": containers,
        "severities": severities,
        "recommendations": recommendations,
        "unresolved": unresolved,
        "first_seen": first_seen,
        "last_seen": last_seen,
        "sample": sample,
    }


def collect_static_drift(db_path: str, static_cbom: str):
    """Optional static/runtime drift summary using the correlation module."""
    try:
        from correlation import correlate, DEFAULT_ACTIONS
    except Exception as exc:  # pragma: no cover - optional feature
        return {"error": f"correlation module unavailable: {exc}"}
    try:
        result = correlate(
            static_path=static_cbom,
            runtime_path=db_path,
            actions=DEFAULT_ACTIONS,
        )
    except Exception as exc:
        return {"error": str(exc)}
    return {
        "summary": result.get("summary", {}),
        "metrics": result.get("metrics", {}),
    }


# --------------------------------------------------------------------------
# Rendering
# --------------------------------------------------------------------------


def esc(value) -> str:
    return html.escape("" if value is None else str(value))


def pct(part: int, total: int) -> str:
    return f"{(100.0 * part / total):.1f}%" if total else "0.0%"


def _severity_chip(severity: str) -> str:
    return (
        f'<span class="chip sev-{severity.lower()}">'
        f"{esc(SEVERITY_LABEL.get(severity, severity))}</span>"
    )


def _exposure_chip(exposure: str) -> str:
    css = {
        "shor-vulnerable": "exposed",
        "not-shor-vulnerable": "safe",
        "not-applicable": "neutral",
    }.get(exposure, "unknown")
    return (
        f'<span class="chip {css}">'
        f"{esc(EXPOSURE_LABEL.get(exposure, exposure))}</span>"
    )


def _bar(value: int, maximum: int, css: str = "") -> str:
    width = (100.0 * value / maximum) if maximum else 0.0
    return (
        f'<div class="bar {css}"><span style="width:{width:.1f}%"></span></div>'
    )


def render(model: dict, context: dict) -> str:
    events = model["events"]
    algos = sorted(
        model["algorithms"].values(), key=lambda item: item["events"], reverse=True
    )
    containers = sorted(
        model["containers"].values(), key=lambda item: item["events"], reverse=True
    )
    severities = model["severities"]
    max_algo = max((item["events"] for item in algos), default=0)
    high = severities.get("HIGH", 0) + severities.get("CRITICAL", 0)
    unresolved_rate = pct(model["unresolved"], events)

    window = "No events in scope"
    if model["first_seen"]:
        window = f"{esc(model['first_seen'])} to {esc(model['last_seen'])}"

    scope_bits = []
    if context.get("namespace"):
        scope_bits.append(f"namespace <code>{esc(context['namespace'])}</code>")
    if context.get("since"):
        scope_bits.append(f"since <code>{esc(context['since'])}</code>")
    if context.get("until"):
        scope_bits.append(f"until <code>{esc(context['until'])}</code>")
    scope = ", ".join(scope_bits) or "all recorded events"

    algo_rows = []
    for item in algos:
        rec = item.get("recommendation") or {}
        algo_rows.append(
            f"""
            <tr>
              <td><strong>{esc(item['name'])}</strong><br><span class="muted">{esc(item['family'])}</span></td>
              <td>{_exposure_chip(item['exposure'])}</td>
              <td class="num">{item['events']}</td>
              <td class="num">{len(item['containers'])}</td>
              <td>{_severity_chip(item['severity'])}</td>
              <td>{esc(rec.get('summary') or 'No recommendation recorded')}</td>
            </tr>"""
        )
    if not algo_rows:
        algo_rows.append('<tr><td colspan="6" class="empty">No events matched the selected scope.</td></tr>')

    container_rows = []
    for item in containers:
        state = (
            '<span class="chip safe">Resolved</span>'
            if item["resolved"]
            else '<span class="chip unknown">UNRESOLVED</span>'
        )
        container_rows.append(
            f"""
            <tr>
              <td><code>{esc(item['id'])}</code></td>
              <td>{esc(item['namespace'])}<br><span class="muted">{esc(item['pod'])}</span></td>
              <td>{state}</td>
              <td class="num">{item['events']}</td>
              <td>{esc(', '.join(sorted(item['algorithms'])))}</td>
              <td>{_severity_chip(item['severity'])}</td>
            </tr>"""
        )
    if not container_rows:
        container_rows.append('<tr><td colspan="6" class="empty">No containers in scope.</td></tr>')

    rec_items = []
    for rec in sorted(
        model["recommendations"].values(),
        key=lambda r: (-SEVERITY_ORDER.get(str(r["priority"]).upper(), 2), r["summary"]),
    ):
        actions = "".join(f"<li>{esc(a)}</li>" for a in rec["actions"])
        rec_items.append(
            f"""
            <div class="rec">
              <div class="rec-head">
                <span class="chip prio-{esc(rec['priority'].lower())}">{esc(rec['priority'].upper())}</span>
                <strong>{esc(rec['summary'])}</strong>
              </div>
              {f'<ul>{actions}</ul>' if actions else ''}
            </div>"""
        )
    if not rec_items:
        rec_items.append('<p class="muted">No recommendations were recorded for this scope.</p>')

    sample_rows = "".join(
        f"""
        <tr>
          <td><code>{esc(item['observed_at'])}</code></td>
          <td><code>{esc(item['event_id'])}</code></td>
          <td>{esc(item['process'])}</td>
          <td>{esc(item['algorithm'])}</td>
          <td><code>{esc(item['container'])}</code></td>
          <td>{_severity_chip(item['severity'])}</td>
        </tr>"""
        for item in model["sample"]
    )

    drift_html = ""
    if context.get("drift"):
        drift = context["drift"]
        if drift.get("error"):
            drift_html = (
                '<p class="muted">Static CBOM comparison could not be produced: '
                f"{esc(drift['error'])}</p>"
            )
        else:
            summary = drift.get("summary", {})
            counts = summary.get("drift", {})
            drift_html = (
                '<div class="cards">'
                + "".join(
                    f'<div class="card"><div class="card-value">{counts.get(k, 0)}</div>'
                    f'<div class="card-label">{esc(k.replace("_", " ").title())}</div></div>'
                    for k in ("MATCHED", "STATIC_ONLY", "RUNTIME_ONLY", "UNRESOLVED")
                )
                + "</div>"
                + '<p class="muted">Counts come from the static CBOM supplied for this report.</p>'
            )

    generated = _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    client = context.get("client")
    title = context.get("title") or "Runtime Cryptographic Inventory"

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{esc(title)}</title>
<style>
  :root {{
    --ink: #111827; --muted: #6b7280; --line: #e5e7eb;
    --bg: #ffffff; --panel: #f9fafb; --accent: #0b5cad;
    --high: #b42318; --medium: #b54708; --low: #175cd3; --safe: #067647;
    --unknown: #475467;
  }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; background: var(--bg); color: var(--ink);
         font: 14px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Arial, sans-serif; }}
  .page {{ max-width: 1040px; margin: 0 auto; padding: 40px 32px 64px; }}
  header {{ border-bottom: 2px solid var(--ink); padding-bottom: 18px; margin-bottom: 28px; }}
  .brand {{ font-size: 13px; letter-spacing: .12em; text-transform: uppercase; color: var(--accent); font-weight: 700; }}
  h1 {{ font-size: 30px; line-height: 1.2; margin: 6px 0 8px; }}
  h2 {{ font-size: 19px; margin: 34px 0 12px; padding-bottom: 6px; border-bottom: 1px solid var(--line); }}
  h3 {{ font-size: 15px; margin: 20px 0 8px; }}
  p {{ margin: 8px 0; }}
  .meta {{ color: var(--muted); font-size: 13px; }}
  .meta code, td code {{ font-size: 12px; }}
  .badge {{ display: inline-block; background: #eef4fb; color: var(--accent);
            border: 1px solid #cfe0f5; border-radius: 999px; padding: 2px 10px;
            font-size: 12px; font-weight: 600; }}
  .cards {{ display: grid; grid-template-columns: repeat(5, 1fr); gap: 12px; margin: 18px 0 8px; }}
  .card {{ background: var(--panel); border: 1px solid var(--line); border-radius: 8px; padding: 14px; }}
  .card-value {{ font-size: 26px; font-weight: 700; line-height: 1.1; }}
  .card-label {{ color: var(--muted); font-size: 12px; margin-top: 4px; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 8px; font-size: 13px; }}
  th {{ text-align: left; color: var(--muted); font-weight: 600; font-size: 12px;
        text-transform: uppercase; letter-spacing: .04em; border-bottom: 1px solid var(--line); padding: 8px 6px; }}
  td {{ border-bottom: 1px solid var(--line); padding: 9px 6px; vertical-align: top; }}
  .num {{ text-align: right; font-variant-numeric: tabular-nums; }}
  .muted {{ color: var(--muted); font-size: 12px; }}
  .empty {{ text-align: center; color: var(--muted); padding: 24px; }}
  .chip {{ display: inline-block; border-radius: 999px; padding: 1px 8px;
           font-size: 11px; font-weight: 700; border: 1px solid transparent; white-space: nowrap; }}
  .sev-critical {{ color: #7a271a; background: #fef3f2; border-color: #fecdca; }}
  .sev-high {{ color: var(--high); background: #fef3f2; border-color: #fecdca; }}
  .sev-medium {{ color: var(--medium); background: #fffaeb; border-color: #fedf89; }}
  .sev-low {{ color: var(--low); background: #eff8ff; border-color: #b2ddff; }}
  .sev-unknown {{ color: var(--unknown); background: #f2f4f7; border-color: #d0d5dd; }}
  .exposed {{ color: var(--high); background: #fef3f2; border-color: #fecdca; }}
  .safe {{ color: var(--safe); background: #ecfdf3; border-color: #abefc6; }}
  .neutral {{ color: var(--unknown); background: #f2f4f7; border-color: #d0d5dd; }}
  .unknown {{ color: var(--unknown); background: #f2f4f7; border-color: #d0d5dd; }}
  .prio-high, .prio-critical {{ color: var(--high); background: #fef3f2; border-color: #fecdca; }}
  .prio-medium {{ color: var(--medium); background: #fffaeb; border-color: #fedf89; }}
  .prio-low {{ color: var(--low); background: #eff8ff; border-color: #b2ddff; }}
  .bar {{ background: #f2f4f7; border-radius: 4px; height: 8px; width: 90px; }}
  .bar span {{ display: block; height: 8px; border-radius: 4px; background: var(--accent); }}
  .rec {{ border: 1px solid var(--line); border-radius: 8px; padding: 12px 14px; margin: 10px 0; break-inside: avoid; }}
  .rec-head {{ display: flex; gap: 10px; align-items: baseline; }}
  .rec ul {{ margin: 8px 0 0 18px; padding: 0; }}
  .rec li {{ margin: 3px 0; }}
  .callout {{ background: var(--panel); border-left: 3px solid var(--accent);
              padding: 12px 14px; margin: 14px 0; font-size: 13px; }}
  .two {{ display: grid; grid-template-columns: 1fr 1fr; gap: 20px; }}
  footer {{ margin-top: 44px; border-top: 1px solid var(--line); padding-top: 12px;
            color: var(--muted); font-size: 11px; display: flex; justify-content: space-between; gap: 20px; }}
  @media print {{
    .page {{ max-width: none; padding: 0; }}
    h2 {{ break-after: avoid; }}
    tr {{ break-inside: avoid; }}
  }}
  @media (max-width: 760px) {{
    .cards {{ grid-template-columns: repeat(2, 1fr); }}
    .two {{ grid-template-columns: 1fr; }}
  }}
</style>
</head>
<body>
<div class="page">

<header>
  <div class="brand">{esc(TOOL_NAME)} &middot; runtime cryptographic inventory</div>
  <h1>{esc(title)}</h1>
  <div class="meta">
    {f"Prepared for <strong>{esc(client)}</strong> &middot; " if client else ""}
    Generated {esc(generated)} &middot; scope: {scope}
  </div>
  <div style="margin-top:10px"><span class="badge">Research prototype &middot; evidence report</span></div>
</header>

<p>
This report lists cryptographic key-generation operations that were observed
running on the monitored hosts and containers. It is built from QFense events,
not from package manifests or image contents, so an algorithm appears here only
if a supported library actually invoked it during the capture window.
</p>

<h2>1. Summary</h2>
<div class="cards">
  <div class="card"><div class="card-value">{events:,}</div><div class="card-label">Observed events</div></div>
  <div class="card"><div class="card-value">{len(containers)}</div><div class="card-label">Containers observed</div></div>
  <div class="card"><div class="card-value">{len(algos)}</div><div class="card-label">Algorithms</div></div>
  <div class="card"><div class="card-value">{high}</div><div class="card-label">High or critical findings</div></div>
  <div class="card"><div class="card-value">{unresolved_rate}</div><div class="card-label">Unresolved attribution</div></div>
</div>
<p class="muted">Capture window: {window}. An event is counted once per observed operation; the same algorithm may appear many times.</p>

<h2>2. Algorithms observed at runtime</h2>
<table>
  <thead><tr><th>Algorithm</th><th>Quantum exposure</th><th class="num">Events</th><th class="num">Containers</th><th>Peak severity</th><th>Assessment</th></tr></thead>
  <tbody>{''.join(algo_rows)}</tbody>
</table>
<p class="muted">
  "Shor-vulnerable" means the algorithm family is broken by a sufficiently large
  quantum computer running Shor's algorithm. It is a migration signal, not a
  statement that the key is weak today.
</p>

<h2>3. Containers and attribution</h2>
<table>
  <thead><tr><th>Container</th><th>Namespace / pod</th><th>Attribution</th><th class="num">Events</th><th>Algorithms</th><th>Peak severity</th></tr></thead>
  <tbody>{''.join(container_rows)}</tbody>
</table>
<div class="callout">
  <strong>Why some rows say UNRESOLVED.</strong>
  QFense captures the cgroup identifier inside the kernel probe. If the pod
  metadata cannot be resolved, the event is still recorded and attributed to
  the container, but the workload is reported as <code>UNRESOLVED</code> instead
  of being guessed. This is deliberate: an honest gap is more useful than a
  confident error.
</div>

<h2>4. Recommended actions</h2>
{''.join(rec_items)}

<h2>5. Evidence appendix</h2>
<p class="muted">Most recent 15 events in scope. Event identifiers can be used to retrieve the raw record from the SQLite store.</p>
<table>
  <thead><tr><th>Observed at</th><th>Event ID</th><th>Process</th><th>Algorithm</th><th>Container</th><th>Severity</th></tr></thead>
  <tbody>{sample_rows or '<tr><td colspan="6" class="empty">No events in scope.</td></tr>'}</tbody>
</table>

{f'<h2>6. Static and runtime comparison</h2>{drift_html}' if drift_html else ''}

<h2>{'7' if drift_html else '6'}. Method and limitations</h2>
<div class="two">
  <div>
    <h3>Method</h3>
    <p class="muted">
      Events were collected by the QFense eBPF agent, validated against the
      versioned event schema, ingested into SQLite, and assessed by the versioned
      risk engine. Counts in this report are derived only from stored events.
      No key material or plaintext is captured.
    </p>
  </div>
  <div>
    <h3>Limitations</h3>
    <p class="muted">
      Single-node scope. Key-generation operations only; signing, encryption and
      TLS handshake context are not covered by this release. Unsupported:
      OpenSSL 1.1.1, NSS, statically linked C crypto and stripped Go binaries.
      Severity is an algorithm-level assessment of observed evidence, not an
      exploit prediction or a compliance conclusion.
    </p>
  </div>
</div>

<footer>
  <div>{esc(TOOL_NAME)} {esc(TOOL_VERSION)} &middot; ruleset <code>{esc(context.get('ruleset') or 'unknown')}</code></div>
  <div>Generated {esc(generated)} &middot; {events:,} events &middot; {esc(os.path.basename(context.get('db') or 'qfense.db'))}</div>
</footer>

</div>
</body>
</html>
"""


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------


def _ruleset(db_path: str) -> str:
    try:
        conn = sqlite3.connect(db_path, timeout=5.0)
        row = conn.execute(
            "SELECT assessment FROM events WHERE assessment IS NOT NULL LIMIT 1"
        ).fetchone()
        conn.close()
        if row and row[0]:
            assessment = json.loads(row[0])
            ruleset = assessment.get("ruleset") or {}
            if ruleset.get("hash"):
                return str(ruleset["hash"])
    except Exception:
        pass
    return "unknown"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="qfense assess",
        description="Generate a client-facing HTML report from a QFense SQLite store.",
    )
    parser.add_argument("--db", default="qfense.db", help="path to qfense.db")
    parser.add_argument("--out", default="qfense-report.html", help="output HTML path")
    parser.add_argument("--title", default="Runtime Cryptographic Inventory")
    parser.add_argument("--client", default=None, help="optional client name")
    parser.add_argument("--namespace", default=None, help="only this namespace")
    parser.add_argument("--since", default=None, help="ISO timestamp lower bound")
    parser.add_argument("--until", default=None, help="ISO timestamp upper bound")
    parser.add_argument(
        "--static-cbom",
        default=None,
        help="optional static CycloneDX CBOM for a drift section",
    )
    parser.add_argument(
        "--json-out",
        default=None,
        help="optional path for a machine-readable summary",
    )
    args = parser.parse_args(argv)

    if not Path(args.db).exists():
        print(f"error: database not found: {args.db}", file=sys.stderr)
        return 2

    model = collect(args.db, args.namespace, args.since, args.until)
    context = {
        "db": args.db,
        "client": args.client,
        "title": args.title,
        "namespace": args.namespace,
        "since": args.since,
        "until": args.until,
        "ruleset": _ruleset(args.db),
    }
    if args.static_cbom:
        context["drift"] = collect_static_drift(args.db, args.static_cbom)

    Path(args.out).write_text(render(model, context), encoding="utf-8")
    print(f"wrote {args.out} ({model['events']} events)")

    if args.json_out:
        summary = {
            "generated_at": _dt.datetime.now(_dt.timezone.utc).isoformat(),
            "tool": {"name": TOOL_NAME, "version": TOOL_VERSION},
            "scope": {
                "namespace": args.namespace,
                "since": args.since,
                "until": args.until,
            },
            "events": model["events"],
            "containers": len(model["containers"]),
            "algorithms": {
                name: {
                    "family": item["family"],
                    "exposure": item["exposure"],
                    "events": item["events"],
                    "severity": item["severity"],
                }
                for name, item in model["algorithms"].items()
            },
            "severity_counts": dict(model["severities"]),
            "unresolved_events": model["unresolved"],
            "first_seen": model["first_seen"],
            "last_seen": model["last_seen"],
        }
        Path(args.json_out).write_text(
            json.dumps(summary, indent=2, sort_keys=True), encoding="utf-8"
        )
        print(f"wrote {args.json_out}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
