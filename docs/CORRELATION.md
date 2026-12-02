# Static/runtime correlation

`correlation.py` compares a static CycloneDX CBOM with QFense runtime
observations. It never fabricates a link: a component is matched only when
explicit library/workload identity supports it, and insufficient evidence is
reported as `UNRESOLVED`.

## 1. Command

```bash
python3 correlation.py \
  --static static-bom.json \
  --runtime events.jsonl \
  --window-start-ns 1000 \
  --window-end-ns 2000 \
  --json correlation.json \
  --report correlation.md \
  --cyclonedx correlation.cdx.json
```

`--runtime` accepts a JSON array, JSONL, or the QFense SQLite database. The
default action filter is `Keygen Success`; `--actions all` correlates every
supported action.

## 2. Drift categories

| Category | Meaning |
|---|---|
| `MATCHED` | identity links the pair and the observed algorithm agrees |
| `STATIC_ONLY` | a monitoring window is defined, the static component has resolved identity, and no runtime candidate exists in that window |
| `RUNTIME_ONLY` | runtime identity is resolved and the observed algorithm is absent from the static inventory |
| `VERSION_MISMATCH` | identity links the pair but comparable versions differ |
| `ALGORITHM_MISMATCH` | identity links the pair but the algorithms differ |
| `UNRESOLVED` | identity, duplicate, algorithm or version evidence is insufficient |

Important semantics:

- `STATIC_ONLY` means **not observed during the supplied window**, not "unused".
  Without a window, the result is `UNRESOLVED`.
- `RUNTIME_ONLY` means **not found in the supplied inventory**, not "absent from
  the codebase".
- `MATCHED` requires explicit identity; algorithm-name overlap alone is not
  enough.
- Incomparable versions (for example `3.0.2` vs `nightly`) yield `UNRESOLVED`.
- Unknown versions are never invented.

## 3. Outputs

- JSON conforming to `schemas/correlation-v1.schema.json`;
- a Markdown report for humans;
- an optional CycloneDX 1.7 correlation document.

## 4. Evidence

Controlled fixture with ground truth (Phase 3):

| Metric | Value |
|---|---:|
| precision | 1.00 |
| recall | 1.00 |
| `MATCHED` | 5 |
| `STATIC_ONLY` | 2 |
| `RUNTIME_ONLY` | 1 |
| `UNRESOLVED` | 7 |

Real companion-scanner baseline:

| Metric | Value |
|---|---:|
| `MATCHED` | 0 |
| `UNRESOLVED` | 9 |
| precision/recall | undefined (no predicted pairs) |

The real result is the central finding: with the scanner's current contract
(no library version or runtime identity), the engine cannot justify a match and
reports nine unresolved components instead of manufacturing nine plausible
links. This is an honest limitation of the current static/runtime interface, not
a correlation bug.

Phase 6B re-ran the controlled fixture and synthetic scaling:

| Case | Processing time | Result |
|---|---:|---|
| controlled fixture | 1.77 ms | precision 0.900, recall 1.000 |
| 600 synthetic events | 79.5 ms | 200/200 matched |
| 600 real Phase 6B events | 71.7 ms | 1 honest match, 1 finding |

The controlled precision difference between Phase 3 (1.00) and Phase 6B
(0.900) is caused by a deliberately included controlled mismatch case, not by a
logic change; the raw results are preserved in
[`benchmarks/phase6b/raw/correlation/`](../benchmarks/phase6b/raw/correlation/).

## 5. Limitations

- The scanner must expose version, library path or container identity for a
  match. A static inventory with only algorithm names cannot be correlated.
- Correlation is over a supplied time window; a different window yields
  different `STATIC_ONLY` results.
- The tool does not execute the scanner and does not validate its findings.
- Processing-time numbers are for small fixtures and are not a production
  capacity claim.
