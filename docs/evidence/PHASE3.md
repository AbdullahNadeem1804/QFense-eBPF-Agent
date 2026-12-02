# Phase 3 — Static/runtime cryptographic correlation

Status: implemented and evaluated with controlled and real-scanner datasets.
The QFense-CBOM-Scanner is treated as an external, unmodified dependency.

- Branch: `phase3-correlation`
- Agent baseline: Phase 2 commit `831695f` (`phase2-attribution`)
- Engine: `correlation.py`
- Output schema: `schemas/correlation-v1.schema.json`
- Metrics artifact: `docs/evidence/phase3-metrics.json`
- Scanner dependency: QFense-CBOM-Scanner (CycloneDX 1.6 output)

## 1. Scope

Phase 3 answers a narrow question: **given a static cryptographic inventory and
a set of eBPF runtime observations, which static entries can be honestly linked
to which runtime operations, and where do the two evidence sources disagree?**

The phase delivers:

- a CycloneDX CBOM parser for the real scanner output;
- a runtime event parser for v1.0/v1.1 JSON, JSONL, and the dashboard SQLite
  `events` table;
- one normalized component/observation model shared by both sides;
- explicit component-identity resolution from static properties;
- conservative static/runtime matching;
- the six required drift categories with evidence and confidence;
- machine-readable JSON, a Markdown report, and a CycloneDX 1.7 export;
- a controlled dataset with ground truth, plus a real-scanner baseline;
- measured precision, recall, false matches, unresolved rate, processing time,
  and inventory coverage.

The phase deliberately does **not** modify the scanner, does not infer identity
from algorithm names, and does not use AI/ML.

## 2. Architecture

```
QFense-CBOM-Scanner ──► CycloneDX 1.6 JSON
                              │
                              ▼
                     static parser ──► normalized static components
                              │              │
                              │              ▼
                              │        identity resolution
                              │              │
                              ▼              ▼
                     static metadata   correlation engine ◄── monitoring window
                                             ▲
                                             │
QFense eBPF agent ──► v1.0/v1.1 events ──► runtime parser ──► normalized observations
      or dashboard SQLite `events` table
                                             │
                                             ▼
                     findings + drift + evidence + confidence
                              │
              ┌───────────────┼────────────────┐
              ▼               ▼                ▼
        JSON result     Markdown report   CycloneDX 1.7
```

The engine is a standalone module and CLI (`correlation.py`). It imports
`cbom.py` only to reuse the vendored CycloneDX 1.7 validation and
algorithm-family rules. It imports `qfense_schema.py` to validate strict v1.1
runtime events. No scanner code is imported at runtime; the fixture generator
imports the scanner only to produce a reproducible baseline.

## 3. Actual scanner output contract

The scanner was inspected directly before designing the parser. Its real output
is CycloneDX **1.6**, not an assumed richer schema:

- each finding is `type: cryptographic-asset`;
- `bom-ref` is `crypto-asset-N`;
- `name` is a scanner label such as `RSA`, `EC`, `LEGACY JAVA CRYPTO` or
  `LEGACY GO CRYPTO`;
- properties are `language`, `file_location`, `line_number`, `pqc_status`;
- there is **no** `version`, **no** `cryptoProperties`, and **no** library,
  pod, container or workload identity.

Phase 3 therefore does not assume that static findings contain complete
`cryptoProperties`. The parser accepts optional identity/version properties when
a caller supplies them, but the baseline path only sees what the scanner really
emits.

### Optional identity properties

The controlled dataset uses optional CycloneDX properties to model an enriched
inventory:

| Property | Meaning |
| --- | --- |
| `library_path` | absolute runtime library path |
| `pod_uid` | Kubernetes pod UID |
| `container_id` | full container ID |
| `version` | component/library version |

Namespaced aliases (`qfense:library_path`, `k8s.pod.uid`, `container.id`, …) are
accepted. These properties are **not** emitted by the current scanner; they are
a forward-compatible extension point, not a claim about current output.

## 4. Normalized model

### Static component

`component_id`, `source_ref` (`bom-ref`), `name`, canonical `algorithm`, raw
`algorithm_raw`, `version`, `identity`, `identity_status`, `occurrences`
(language/file/line/context), original `properties`, `purl`,
`cyclonedx_type`, `crypto_asset_type`, `drift`, `finding_id`, `correlation_refs`.

### Runtime observation

`observation_id`, `observation_ref`, `algorithm`, `algorithm_raw`,
`library_path`, `library_version`, `library_dev`, `library_ino`, `container`,
`container_id`, `pod_uid`, `namespace`, `pod_name`, `node`, `process_identity`,
`pid`, `tgid`, `first_timestamp_ns`, `last_timestamp_ns`, `actions`,
`event_ids`, `operation_count`, `source`, `agent_instance`, identity/version/
algorithm conflict flags, `drift`, `finding_ids`, `correlation_refs`.

Events are grouped into one observation per
`(observation_ref | workload + container + process + library object + algorithm)`.
This keeps a repeated keygen from becoming many rows while preserving distinct
workloads that map the same library object.

### Identity resolution

A static component is `RESOLVED` only when it carries at least one explicit
identity key: `library_path`, `container_id`, or a pod UID combined with a
library/container anchor. A pod UID alone is intentionally too weak for an
automatic match. Missing metadata stays `UNRESOLVED`; the engine never invents
it.

## 5. Matching and classification rules

A static component and a runtime observation are linked only when explicit
identity agrees. Algorithm-name overlap alone is never sufficient; otherwise
every `RSA` finding would match every `RSA` observation.

| Category | Rule |
| --- | --- |
| `MATCHED` | Identity links the pair and the algorithm agrees. Version may be unknown on either side; an unknown version is not a mismatch. |
| `VERSION_MISMATCH` | Identity links the pair, algorithms agree, both versions are present, comparable, and different. |
| `ALGORITHM_MISMATCH` | Identity links the pair but the observed algorithm differs from the static algorithm. |
| `STATIC_ONLY` | A monitoring window is defined, the static component has resolved identity, and no runtime candidate exists in that window. |
| `RUNTIME_ONLY` | Identity is resolved and the observed algorithm is absent from the static inventory. |
| `UNRESOLVED` | Evidence is insufficient: no identity, ambiguous duplicates, missing algorithm, or incomparable versions. |

Semantics that are enforced in code and tests:

- `STATIC_ONLY` means **not observed during the defined window**, never
  "unused". Without an explicit or observed window the engine emits
  `UNRESOLVED`, not `STATIC_ONLY`.
- `RUNTIME_ONLY` means **not found in the supplied inventory**, never
  "malicious". Many legitimate runtime dependencies are absent from a static
  source scan.
- Unknown versions remain `null`. The engine never fills them in.
- A runtime algorithm string is not promoted to a fully identified component.
- `MATCHED` requires explicit identity evidence.
- Incomparable versions (for example `3.0.2` vs `nightly`) yield `UNRESOLVED`
  while keeping the link visible.
- Ambiguous duplicate static findings remain distinct and unresolved.

Confidence is evidence-derived, not statistical: matches with a strong identity
key score high, version/algorithm mismatches score medium, absence-based and
ambiguous cases score low, and unresolved cases carry score 0.

## 6. Outputs

### Machine-readable result

The JSON result conforms to `schemas/correlation-v1.schema.json`
(`qfense-correlation/1.0`). It contains `monitoring_window`, `inputs`,
`summary`, `metrics`, `static_components`, `runtime_observations`, `findings`,
and optional `ground_truth`.

Each finding carries a stable `finding_id`, the drift category, static and
runtime references, a human-readable reason, a confidence object, per-link
evidence (identity key, static value, runtime value, whether they agree), and
overall evidence statements.

### Markdown report

`correlation.render_markdown()` produces a reviewer-facing report with inputs,
the monitoring window, drift counts, evaluation metrics, grouped findings, and
explicit caveats about absence, maliciousness, versions and algorithm-only
overlap.

### CycloneDX export

`correlation.build_cyclonedx()` emits CycloneDX 1.7 and is validated with
`cbom.validate_cbom`. Unknown versions are omitted rather than written as
`UNRESOLVED`. Algorithm families are emitted only for exact known family names;
`RSA` is not force-mapped to a guessed family.

## 7. Experimental design

### Baseline dataset

- Static side: real output from the unmodified scanner over
  `tests/phase3/fixtures/scan_target/` (Python RSA/EC, legacy Java, legacy Go).
- Runtime side: three real-shaped v1.1 events (host plus two pods).
- Ground truth: no honest static/runtime pair exists, because the scanner emits
  no version or runtime identity.

This dataset measures the honest ceiling of the current integration. It is not
a negative control for the matching algorithm; it is a measurement of the
scanner's current contract.

### Controlled dataset

- 13 enriched static components with explicit library/pod/container identity and
  versions where applicable.
- 14 runtime records, 13 inside an explicit window `[1000, 2000]`; one record
  before the window must be excluded.
- 13 runtime observations after grouping.
- Ground-truth pairs plus per-component drift labels.

The controlled cases cover:

| Case | Fixture |
| --- | --- |
| Exact match | `static-rsa-pod-a` / `obs-pod-a` |
| Static-only inside window | `static-ec-pod-b`, `static-rsa-pod-k` |
| Runtime-only | `obs-pod-c` (`ML-KEM` absent statically) |
| Version change | `static-rsa-pod-d` (1.1.1) / `obs-pod-d` (3.0.2) |
| Algorithm change | `static-rsa-pod-e` (RSA) / `obs-pod-e` (EC) |
| Unknown static version | `static-rsa-version-unknown` / `obs-pod-j` |
| Unknown runtime version | `obs-pod-f`, `obs-pod-g` |
| Incomparable versions | `static-rsa-incomparable` / `obs-pod-weird` |
| Ambiguous duplicate names | `static-rsa-ambig-1/2` |
| Missing metadata | `static-rsa-nometa`, `obs-missing-algo` |
| One static library, two workloads | `static-rsa-shared-lib` / `obs-pod-h`, `obs-pod-i` |
| Host workload (no container) | `static-rsa-host` / `obs-host` |
| Out-of-window event | `obs-pod-k-outside` |

### Metrics

- **Precision/recall**: predicted pairs vs ground-truth pairs.
- **False matches**: predicted pairs absent from ground truth.
- **Unresolved rate**: `UNRESOLVED` findings / all findings.
- **Processing time**: wall-clock parse + correlate time, repeated and reported
  as median/min/max.
- **Inventory coverage**: fraction of static components with a runtime link,
  fraction of runtime observations with a static link, and identity-resolution
  fractions.
- **Drift accuracy and confusion matrices**: required because a correct match
  can still be misclassified.

## 8. Results

Measured with `python3 tests/phase3/evaluate.py --repetitions 10`; the full
artifact is `docs/evidence/phase3-metrics.json`.

### Controlled dataset

| Metric | Value |
| --- | --- |
| Static components | 13 |
| Runtime observations | 13 |
| Findings | 17 |
| `STATIC_ONLY` | 2 |
| `RUNTIME_ONLY` | 1 |
| `MATCHED` | 5 |
| `VERSION_MISMATCH` | 1 |
| `ALGORITHM_MISMATCH` | 1 |
| `UNRESOLVED` | 7 |
| Matching precision | 1.00 |
| Matching recall | 1.00 |
| False matches | 0 |
| Unresolved rate | 0.4118 |
| Static drift accuracy | 1.00 (13/13) |
| Runtime drift accuracy | 1.00 (13/13) |
| Static components with runtime link | 8/13 (0.6154) |
| Runtime observations with static link | 9/13 (0.6923) |
| Processing time, median | 0.615 ms (min 0.563, max 1.408) |

Note that the static coverage fraction (8/13) is lower than the matched
classification count (5 plus mismatches) because coverage also counts linked
mismatch/unresolved components, while two static-only and three unlinked
components have no runtime link. Runtime coverage 9/13 reflects one
runtime-only observation plus three runtime observations that remain unresolved.

### Real-scanner baseline

| Metric | Value |
| --- | --- |
| Static components | 6 |
| Runtime observations | 3 |
| Findings | 9 |
| `MATCHED` | 0 |
| `UNRESOLVED` | 9 |
| Precision / recall | undefined (no pairs) |
| False matches | 0 |
| Unresolved rate | 1.00 |
| Static coverage | 0.00 |
| Runtime coverage | 0.00 |
| Processing time, median | 0.502 ms (min 0.463, max 0.659) |

This is the central research result: with the scanner's current contract, the
honest correlation rate is zero. Algorithm names alone do not justify a match,
so the engine reports `UNRESOLVED` instead of manufacturing 9 plausible-looking
links. The engine itself is not failing; the static evidence lacks identity and
version fields.

## 9. Interpretation

- Conservative matching achieves perfect precision and recall **on the
  controlled dataset**, where identity is present and deliberately unambiguous.
  This validates the rules, not real-world coverage.
- The baseline shows that static/runtime correlation is currently limited by
  **inventory metadata**, not by the correlation algorithm.
- The unresolved rate is intentionally high. Lowering it by matching on
  algorithm names would create false matches and destroy the semantic value of
  the drift categories.
- `STATIC_ONLY` and `RUNTIME_ONLY` remain scoped statements about the supplied
  window and inventory. Neither is an absence-of-component claim.

## 10. Limitations

1. The current scanner emits no versions, library identity, pod/container
   identity, or complete `cryptoProperties`. Real-world matching is therefore
   `UNRESOLVED` by construction.
2. The controlled dataset is synthetic. It validates semantics and edge-case
   handling; it is not a field-representative sample.
3. Runtime v1.0/v1.1 events do not carry `library_version`. Version tests use
   the normalized observation format's optional `library_version`.
4. `STATIC_ONLY` depends on the monitoring window. A short or idle window will
   over-report it; the engine surfaces the window and refuses to emit
   `STATIC_ONLY` when no window is defined.
5. Host observations have no pod/container identity; they match only through
   the library path.
6. Identity is compared as normalized text. Bind-mount aliases and deleted
   mappings can still prevent a legitimate match, which is safer than guessing.
7. Timestamps are monotonic and are only comparable within one boot/node; the
   engine uses them for windowing, not for cross-node ordering.
8. Processing-time numbers are for small fixtures and do not represent
   production scale.

## 11. Test matrix

`tests/phase3/` contains 49 tests:

| File | Coverage |
| --- | --- |
| `test_parsers.py` | CycloneDX 1.6 scanner output, optional identity/version properties, namespaced aliases, non-algorithm skipping, unsupported version rejection, v1.1 events, duplicate grouping, explicit window, SQLite input, legacy events |
| `test_correlation.py` | all six drift categories, ambiguity, missing metadata, unknown/incomparable versions, multi-workload linkage, host identity, identity conflicts, determinism, window scoping, baseline behavior |
| `test_outputs.py` | JSON schema conformance and rejection, CycloneDX 1.7 validation, no invented families/versions, Markdown caveats, `write_outputs`, CLI end-to-end and error path |
| `test_evaluation.py` | precision/recall, drift accuracy, all six categories exercised, coverage, baseline undefined metrics, timing, metrics artifact |

Fixtures are reproducible:

```bash
# Uses the real scanner if available; otherwise keeps the checked-in baseline.
python3 tests/phase3/make_fixtures.py

# Run the Phase 3 suite and regenerate metrics.
python3 tests/phase3/evaluate.py --repetitions 10
# or
tests/phase3/run_tests.sh
```

Correlation CLI:

```bash
python3 correlation.py \
  --static tests/phase3/fixtures/static_enriched.json \
  --runtime tests/phase3/fixtures/runtime_controlled.jsonl \
  --window-start-ns 1000 --window-end-ns 2000 \
  --ground-truth tests/phase3/fixtures/ground_truth_controlled.json \
  --json /tmp/correlation.json \
  --report /tmp/correlation.md \
  --cyclonedx /tmp/correlation.cdx.json
```

`--runtime` accepts JSON, JSONL, or a dashboard SQLite database. `--actions`
defaults to `Keygen Success`; pass a comma-separated list to widen or narrow the
runtime evidence set.

## 12. Phase boundary

Phase 3 stops here. The next meaningful improvement is upstream: emitting
library identity/version (or a resolvable component reference) in the static
CBOM, or adding version metadata to runtime events. Either change would move
the baseline from "all unresolved" to measurable coverage without weakening the
matching rules. No such change is made in this phase, and no further phase is
started.
