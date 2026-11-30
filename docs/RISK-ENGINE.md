# Risk engine

The risk engine turns a raw observation (or an explicit sequence) into a
reproducible, explainable assessment. It is a pure-Python package in
[`risk_engine/`](../risk_engine/) and is independent of Flask.

Versions for `v1.0.0-rc1`:

| Item | Version |
|---|---|
| engine | 1.0.0 |
| assessment | 1.0.0 |
| normalizer | 1.0.0 |
| classifier | 1.0.0 |
| confidence methodology | 1.0.0 |
| ruleset | `qfense-crypto-risk` 1.0.0 |

The active catalogue and ruleset hash are served by
`GET /api/v1/risk/rules`.

## 1. Separation of observation and judgement

The agent and bridge only observe. The control plane computes a risk
assessment from the observation:

```text
raw event(s)
  → normalize        (actions, lifecycle, identity, parameters)
  → classify         (algorithm family and quantum exposure)
  → match rule       (versioned catalogue)
  → score confidence (named factors, deterministic)
  → recommendation   (migration / verification guidance)
  → assessment JSON  (stored and returned)
```

The short `risk`/`reason` fields remain for compatibility, but the full
`assessment` document is the authoritative result.

## 2. Rules

| Rule | Trigger | Severity | Claim scope |
|---|---|---|---|
| QF-R5-001 | context only, no outcome | INFO | algorithm intent only |
| QF-R5-002 | started without outcome | MEDIUM | unresolved potential exposure |
| QF-R5-003 | keygen failed | LOW | failed operation |
| QF-R5-004 | success, Shor-vulnerable family | HIGH | algorithm-level quantum exposure |
| QF-R5-005 | success, post-quantum family | INFO | post-quantum observation, no safety claim |
| QF-R5-006 | success, symmetric/digest family | UNKNOWN | inconsistent observation |
| QF-R5-007 | unknown family | UNKNOWN | unclassified |
| QF-R5-008 | unsupported action | UNKNOWN | unsupported |
| QF-R5-009 | conflicting evidence | UNKNOWN | unresolved conflict |
| QF-R5-010 | verified weak parameters | CRITICAL | verified parameter weakness |

QF-R5-010 never fires on unmodified agent events because the live agent does
not observe key size, curve or parameter set. It exists for callers that supply
separately verified parameter evidence; the HTTP endpoint explicitly cannot set
`key_parameters.verified = true` from a network claim.

## 3. Severity meaning

| Severity | Meaning |
|---|---|
| CRITICAL | verified parameter weakness below the documented minimum |
| HIGH | successful key generation for a family exposed to Shor's algorithm |
| MEDIUM | key generation started, outcome unobserved |
| LOW | key generation reported failure, or incomplete/weak evidence |
| INFO | intent only, or a post-quantum family observation |
| UNKNOWN | evidence insufficient, conflicting or unsupported |

Severity is an **algorithm-level** assessment. It is not an exploit prediction,
a probability of compromise, or a statement that a particular deployment is
vulnerable. A post-quantum observation is not a compliance or safety claim.

## 4. Confidence

Confidence is ordinal (`high`, `medium`, `low`, `unknown`), not a probability.
The score is computed deterministically from named factors:

1. evidence strength of the matched rule;
2. sequence completeness (context/start/outcome);
3. identity resolution (process, library, workload);
4. parameter observation (verified / name-only / absent);
5. classification certainty;
6. conflict penalty;
7. per-rule confidence cap.

Every factor is returned with a `value` and a `rationale`. A successful
RSA/EC key generation with no observed key size typically lands at **medium**
confidence, because the algorithm-level claim is strong but parameters and
usage are unknown. This is intentional.

## 5. Assessment document

`schemas/assessment-v1.schema.json` requires:

`assessment_id`, `assessment_version`, `engine_version`, `ruleset`,
`rule_version`, `severity`, `severity_reason`, `confidence`, `observed_event`,
`operation`, `algorithm`, `key_parameters`, `library_identity`,
`workload_identity`, `explanation`, `recommendation`, `evidence`,
`evidence_refs`, `observation_ref`, `rules`, `unknowns`, `limitations`,
`conflict`.

The document records the exact ruleset version and hash, so a historical
assessment can be reproduced from this code and not silently reinterpreted by a
newer rule.

## 6. Examples

```bash
curl -sS -X POST http://127.0.0.1:5000/api/v1/assess \
  -H "Authorization: Bearer $QFENSE_INGEST_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"algo":"RSA","action":"Keygen Success"}'
```

This produces a HIGH severity for algorithm-level quantum exposure with
`confidence.label = "medium"`, explicit unknowns (key size/scheme/usage), and a
migration recommendation. Supplying only `Keygen Started` produces MEDIUM with
a confidence cap; supplying `Keygen Failed` produces LOW.

## 7. What the engine does not do

- It does not inspect traffic, certificates, cipher suites or key material.
- It does not map generic `RSA`/`EC` to a scheme or a key size.
- It does not report a post-quantum observation as "safe".
- It does not produce a probability of compromise.
- It does not learn or adapt; rules are versioned code.

See [docs/evidence/PHASE5.md](evidence/PHASE5.md) for the full rule and
confidence evidence.
