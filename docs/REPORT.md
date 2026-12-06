# Client report (`qfense assess`)

`report.py` turns the events already stored in `qfense.db` into a single
self-contained HTML report. It uses only the Python standard library, so it can
run on a jump host or a customer laptop without the dashboard dependencies.

## Usage

```bash
# Full inventory
python3 report.py --db qfense.db --out qfense-report.html

# Scope to one namespace and window
python3 report.py --db qfense.db --namespace staging \
  --since 2026-12-01T00:00:00Z --until 2026-12-04T00:00:00Z \
  --out staging-report.html

# Add a static CBOM comparison section
python3 report.py --db qfense.db --static-cbom static-cbom.json \
  --out report.html

# Same thing through the CLI wrapper
./qfense assess --db qfense.db --client "Acme" --out acme-report.html
```

Options:

| Flag | Meaning |
|---|---|
| `--db` | SQLite store written by `bridge.py` (default `qfense.db`) |
| `--out` | output HTML path (default `qfense-report.html`) |
| `--title` | report title |
| `--client` | client name printed on the cover |
| `--namespace` | restrict to one Kubernetes namespace |
| `--since`, `--until` | ISO-8601 bounds on `observed_at` |
| `--static-cbom` | optional static CycloneDX CBOM for a drift section |
| `--json-out` | optional machine-readable summary |

## What the report contains

1. **Summary** – events, containers, algorithms, high/critical findings,
   unresolved-attribution rate, capture window.
2. **Algorithms observed at runtime** – family, quantum exposure, event count,
   container count, peak severity, assessment summary.
3. **Containers and attribution** – container id, namespace/pod, whether the
   workload resolved, algorithms seen, peak severity.
4. **Recommended actions** – deduplicated recommendations from the risk engine.
5. **Evidence appendix** – the most recent 15 events with event IDs.
6. **Static/runtime comparison** – only when `--static-cbom` is supplied.
7. **Method and limitations** – the honest scope of the release.

The HTML is print-ready (A4/Letter) and can be exported to PDF from any browser
with `Ctrl+P` → *Save as PDF*.

## Capture window

The report does not start or stop collection. For a customer engagement:

1. Deploy the release DaemonSet and start the bridge/dashboard.
2. Let the workload run for the agreed window (typically 48–72 hours).
3. Stop the bridge, copy `qfense.db` to the analysis machine.
4. Run `qfense assess` and deliver the HTML/PDF plus the CBOM export.

A fixed window matters: the report states the exact first and last observation
so the reader can see what was and was not covered.
