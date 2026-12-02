# Phase 5 — Evidence-aware cryptographic risk intelligence

Status: implemented and tested on the validated Phase 3 core and the Phase 2
observation contract. Phase 5 stops here. No optimization, agent change or
later-phase work is included.

- Branch base: `phase3-correlation` / Phase 6A baseline at `ee18024`
- Engine: `risk_engine/`
- Output schema: `schemas/assessment-v1.schema.json`
- Tests: `tests/phase5/`
- Observation pipeline: unchanged (`core-agent` → `bridge.py` → Flask ingestion)

## 1. Objective

Improve the existing risk engine so that an assessment separates:

1. the raw observed event;
2. the algorithm family;
3. the operation type;
4. whether the operation succeeded;
5. key parameters, but only where actually observed;
6. library identity;
7. workload identity;
8. severity;
9. confidence;
10. an assessment explanation;
11. a recommendation;
12. evidence references.

The previous implementation mapped `action` plus a substring of `algo` to a
string (`Context Created → INFO`, `RSA Keygen Success → HIGH`,
`PQC substring → PQC_OBSERVED`). It had no family model, no confidence, no
conflict handling, no evidence references and no way to distinguish an observed
key from an observed attempt.

Phase 5 replaces that projection with a versioned engine. The event pipeline,
schemas and persistence path are not replaced: the engine consumes the same raw
events and stores an additional explainable document beside the historical
`risk` / `reason` columns.

## 2. Separation of observation and assessment

The observation pipeline remains the only source of facts:

- `core-agent` uprobes on `EVP_PKEY_CTX_new_from_name` and
  `EVP_PKEY_generate`;
- one event per context creation, key-generation entry and key-generation
  return (`Keygen Success` or `Keygen Failed`);
- the algorithm string passed to `EVP_PKEY_CTX_new_from_name`;
- process, library and workload identity from Phase 2.

The engine never writes to an event. `normalize_event` builds a separate
evidence record and copies only values that exist. Missing values stay missing.
`risk_engine.assess_event` returns a new assessment. Tests assert that input
events are byte-for-byte unchanged.

This separation is what allows the same observation to produce different
assessments without rewriting history: rules can be versioned, and an old
assessment keeps the ruleset hash that produced it.

## 3. Evidence normalization

`risk_engine/normalize.py` produces:

| Field | Meaning |
|---|---|
| `evidence_ref` | `event:<event_id>` when available, otherwise a content hash `ev-…`; stable for the same event. |
| `action` / `action_raw` | Supported lifecycle action, or a preserved raw string with `supported_action: false`. |
| `success` | `true` only for `Keygen Success`, `false` only for `Keygen Failed`, otherwise `null`. Never inferred. |
| `operation_id` | Preserved when present; never generated. |
| `algorithm` | Classification of the observed name (section 4). |
| `key_parameters` | Explicit `observed` / `verified` state, values, name claims and the list of parameters that were **not** observed. |
| `library` | Path, id, dev, ino and a `resolved` flag. |
| `workload` | Process name/identity, container, namespace, pod and resolution flags. |
| `provenance` | Source, node, agent instance. |
| `sequence_complete` | True only when initiation and an outcome were both supplied. |
| `missing_sequence_steps` | Named missing lifecycle steps (`keygen_started`, `keygen_outcome`, `algorithm_context`). |
| `conflicts` | Explicit conflict records, each with kind, detail and evidence refs. |

Normalization deliberately has no defaults such as `"Unknown"`, `"RSA"` or
`"2048"`. Empty evidence produces an unknown observation, not a guessed one.

### What the live agent actually observes

The agent reports the algorithm name only. It does not observe modulus size,
curve, parameter set, padding, key usage, key lifetime, storage or protocol
context. Consequently, for every unmodified agent event:

```json
{
  "key_parameters": {
    "observed": false,
    "verified": false,
    "source": "not-observed",
    "values": {},
    "unobserved": ["modulus_bits", "scheme"]
  }
}
```

Parameter-looking tokens in a name (`RSA-2048`, `EC-P256`, `ML-KEM-768`) are
preserved as `name_claims` with `name_claims_verified: false`. They are shown to
the analyst but are **not** used to decide severity or to claim a key size.

`assess_events(..., parameters={...})` accepts separately verified parameter
evidence for future trusted integrations (for example a verified inventory
join). The live pipeline never supplies it, and the HTTP assessment endpoint
cannot set `verified`.

## 4. Algorithm classification

`risk_engine/classify.py` maps the observed name to a family, kind, quantum
exposure and standardization label. It classifies names, not protocols.

| Family | Examples | Kind | Quantum exposure |
|---|---|---|---|
| RSA | `RSA`, `RSA-PSS`, `rsaEncryption` | public-key | Shor-vulnerable |
| ECC | `EC`, `ECDSA`, `ECDH`, `P-256`, `prime256v1` | public-key | Shor-vulnerable |
| XDH | `X25519`, `X448` | public-key | Shor-vulnerable |
| EdDSA | `Ed25519`, `Ed448` | public-key | Shor-vulnerable |
| DH / DSA | `DH`, `ffdhe2048`, `DSA` | public-key | Shor-vulnerable |
| ML-KEM | `ML-KEM-512/768/1024`, `Kyber` | KEM | not Shor-vulnerable |
| ML-DSA | `ML-DSA-44/65/87`, `Dilithium` | signature | not Shor-vulnerable |
| SLH-DSA | `SLH-DSA-SHA2-128s`, `SPHINCS+` | signature | not Shor-vulnerable |
| FN-DSA | `FN-DSA`, `Falcon` | signature | not Shor-vulnerable |
| symmetric | `AES-256-GCM`, `ChaCha20`, `HMAC` | symmetric | not applicable |
| digest | `SHA256`, `SHA3`, `MD5` | digest | not applicable |
| unknown | anything else | unknown | unknown |

Rules that protect against scheme inference:

- `RSA` yields `declared_scheme: null`. `PSS`, `OAEP` and `PKCS#1` are recorded
  only when those tokens are present in the name, and always with
  `verified: false`.
- A generic RSA event never produces a modulus size. `RSA-2048` produces only
  an unverified name claim.
- `ML-KEM` is post-quantum, but the classifier does not claim a parameter set
  unless the name contains one, and never treats the family as compliant.
- An unrecognized name is `unknown`, not assumed to be classical or safe.

Merging several events for one operation preserves distinct families. Two
families become `MULTIPLE` and are handled as a conflict, never by picking one
arbitrarily.

## 5. Rule catalogue and severity decisions

Rules live in `risk_engine/rules.py`. Each rule has an id, semver, title,
description, severity, claim scope, machine-readable conditions, starting
evidence strength, optional confidence cap and recommendation id.

| Rule | Observed evidence | Severity | Claim scope | Confidence cap |
|---|---|---|---|---|
| `QF-R5-001` | Context created; no keygen outcome | INFO | algorithm intent only | none |
| `QF-R5-002` | Keygen started; no outcome | MEDIUM | unresolved potential exposure | medium |
| `QF-R5-003` | Keygen failed | LOW | failed operation | none |
| `QF-R5-004` | Keygen success; Shor-vulnerable family | HIGH | algorithm-level quantum exposure | none |
| `QF-R5-005` | Keygen success; post-quantum family | INFO | post-quantum family observation | none |
| `QF-R5-006` | Keygen success; symmetric/digest family | UNKNOWN | inconsistent or unsupported observation | low |
| `QF-R5-007` | Any outcome; unclassified family | UNKNOWN | unclassified algorithm | low |
| `QF-R5-008` | Unsupported action / no usable action | UNKNOWN | unsupported observation | low |
| `QF-R5-009` | Conflicting evidence | UNKNOWN | unresolved conflict | low |
| `QF-R5-010` | Verified parameters below minimum | CRITICAL | verified parameter weakness | none |

### Why each severity

**INFO — context created (R5-001).** The evidence is an algorithm context
request. No key-generation entry or return was observed. INFO records intent
without asserting that key material exists.

**MEDIUM — keygen started, outcome missing (R5-002).** The entry probe fired, so
the process began generating a key, but the supplied evidence contains no
`Keygen Success` or `Keygen Failed`. A key may exist. MEDIUM reflects unresolved
potential exposure; the confidence is capped at medium because the outcome is
unknown. This is explicitly not a confirmed key.

**LOW — keygen failed (R5-003).** The return probe reported failure, so the
evidence does not indicate usable key material. LOW reflects the absence of a
generated key. A failure is not treated as a control: it may indicate
misconfiguration.

**HIGH — successful keygen in a Shor-vulnerable family (R5-004).** A key was
generated successfully for RSA, ECC, XDH, EdDSA, DH or DSA. Those families rely
on factoring or discrete logarithms and are exposed to a cryptographically
relevant quantum computer. The observation does not establish key size, curve,
scheme, usage, lifetime or protection, so HIGH is an algorithm-level severity,
not a deployment-specific exploit prediction. RSA and ECC receive the same
severity here because the evidence cannot distinguish their usage or lifetime;
inventing a difference would require evidence the agent does not have.

**INFO — successful keygen in a post-quantum family (R5-005).** The observation
confirms that ML-KEM, ML-DSA, SLH-DSA or FN-DSA was used. It does not
demonstrate correct parameter selection, hybrid operation, side-channel
resistance, key protection, interoperability or compliance. INFO reflects that
the event itself is not a vulnerability indicator. This is deliberately **not**
`SAFE`, `SECURE`, `COMPLIANT` or the retired `PQC_OBSERVED` success state.

**UNKNOWN — non-public-key family on a keygen success (R5-006).** A key
generation success attributed to AES, SHA-256 or another symmetric/digest family
is inconsistent with this instrument's semantics. No risk direction is inferred;
the likely explanations are misattribution or classifier coverage.

**UNKNOWN — unclassified algorithm (R5-007).** No family, exposure or migration
target is known. UNKNOWN is missing intelligence, not evidence of safety.

**UNKNOWN — unsupported action (R5-008).** QFense only instruments the four
key-generation lifecycle actions. An event such as `Sign` or `Encrypt` is outside
that lifecycle, so the engine makes no cryptographic risk inference.

**UNKNOWN — conflict (R5-009).** Success and failure for the same observation,
an action/event-type mismatch, more than one algorithm family, or more than one
`operation_id` means no single outcome can be trusted. The assessment lists each
conflict and its evidence refs.

**CRITICAL — verified weak parameters (R5-010).** Only verified parameter
evidence can trigger this rule. RSA modulus below 2048 bits and EC/DSA field
sizes below 224 bits are documented as weak. The live agent does not observe
parameters, so this rule never fires on unmodified agent events; it exists so
future verified evidence is assessed instead of ignored.

### No simplistic family-to-severity mapping

The engine does not contain `RSA → HIGH` or `PQC → SAFE`. Severity is a function
of the matched rule, which depends on the action, operation outcome, family,
evidence completeness, conflicts and parameter verification. A context event for
RSA is INFO; a failed RSA keygen is LOW; an unknown algorithm success is UNKNOWN.

## 6. Confidence methodology

`risk_engine/confidence.py` computes a deterministic score in `[0, 1]`:

```
score = evidence_strength
      × sequence_completeness
      × identity_resolution
      × parameter_observation
      × classification_certainty
      × conflict_penalty
```

| Factor | Values | Meaning |
|---|---|---|
| `evidence_strength` | 0.30–0.95 | Starting strength of the matched rule's claim. |
| `sequence_completeness` | 0.85–1.00 | Whether context, initiation and outcome were all observed. |
| `identity_resolution` | 0.85–1.00 | 0.85 + 0.05 for each resolved process, library and workload identity. |
| `parameter_observation` | 0.88–1.00 | 0.88 without parameters, 0.92 with unverified name claims, 1.00 with verified parameters. Only applied to key-material claims. |
| `classification_certainty` | 0.65–1.00 | Exact token, heuristic token or unknown family. |
| `conflict_penalty` | 0.50–1.00 | Halves confidence when a conflict is present. |

Labels: `high ≥ 0.80`, `medium ≥ 0.60`, `low ≥ 0.40`, otherwise `unknown`.
A rule-specific cap can lower the label but never raise it: incomplete keygen is
capped at medium, conflict/unsupported/unclassified at low.

Confidence describes **the strength and completeness of the evidence for the
stated claim**. It is not the probability of compromise and it does not measure
key strength. Every factor is emitted with its value and rationale, so an
analyst can see why the label is what it is.

Worked example, complete RSA lifecycle with process and library resolved but no
pod identity and no key parameters:

```
0.95 × 1.00 × 0.95 × 0.88 × 1.00 × 1.00 = 0.7942 → medium
```

The same sequence with verified 3072-bit parameters reaches high confidence;
missing parameters keep it below the high threshold because a parameter claim
cannot be made. Severity remains the rule's HIGH in both cases: confidence and
severity are separate axes.

## 7. Recommendations

`risk_engine/recommend.py` attaches a priority, summary, actions and migration
targets to the rule and family:

- RSA / ECC / XDH / EdDSA / DH / DSA success → inventory usage and lifetime,
  prioritise long-lived confidentiality and signing keys, and plan a hybrid
  migration to ML-KEM (FIPS 203) for key establishment and ML-DSA (FIPS 204) or
  SLH-DSA (FIPS 205) for signatures. For RSA and ECC the recommendation states
  that the generic observation does not identify the scheme, curve or usage.
- Post-quantum success → verify parameter set, hybrid mode and key protection
  against policy, confirm the path is actually used, and do not report
  compliance or security from the observation alone.
- Incomplete sequence → collect the missing outcome; do not record a confirmed
  key.
- Failed → confirm the failure is expected; it is not a control.
- Unknown / unsupported / conflict → extend classification or resolve the
  evidence before acting.
- Verified weak parameters → rotate or reissue with compliant parameters.

`compliance_claim` is always `null`. Observation is not certification.

## 8. Rule versioning

`risk_engine/versions.py` pins:

- engine `1.0.0`
- assessment `1.0.0`
- assessment schema `1.0.0`
- normalizer `1.0.0`
- classifier `1.0.0`
- confidence methodology `1.0.0`
- ruleset `qfense-crypto-risk` `1.0.0`

Every rule carries its own semver. The ruleset hash is computed over the
canonical metadata of every rule (id, version, title, description, severity,
claim scope, conditions, evidence strength, cap, recommendation id). Current
hash:

```
sha256:594b51890aab311427befd4828c8c8f206c7d87467498c4f582134bcb564e1c4
```

The hash is recorded in every assessment and exposed by
`GET /api/v1/risk/rules`. Any rule change requires a new rule version and a new
ruleset version, so an assessment can be reproduced and cannot be silently
reinterpreted by a newer rule.

## 9. Assessment output

Schema: `schemas/assessment-v1.schema.json`. Every assessment is validated in
the tests. Abridged example (complete RSA lifecycle):

```json
{
  "assessment_id": "asm-f4d4d7f920a546ab",
  "assessment_version": "1.0.0",
  "ruleset": {
    "id": "qfense-crypto-risk",
    "version": "1.0.0",
    "hash": "sha256:594b51890aab311427befd4828c8c8f206c7d87467498c4f582134bcb564e1c4"
  },
  "rule_version": "1.0.0",
  "severity": "HIGH",
  "severity_reason": "HIGH: a key was generated successfully for an asymmetric family that is exposed to quantum cryptanalysis; key size, scheme, usage and lifetime were not observed.",
  "confidence": {
    "label": "medium",
    "score": 0.7942,
    "methodology_version": "1.0.0",
    "factors": [
      {"name": "evidence_strength", "value": 0.95, "rationale": "QF-R5-004 describes the claim 'algorithm-level quantum exposure'."},
      {"name": "sequence_completeness", "value": 1.0, "rationale": "Context creation, key-generation initiation and outcome were all observed."},
      {"name": "identity_resolution", "value": 0.95, "rationale": "2 of 3 identity dimensions resolved (process, library, workload)."},
      {"name": "parameter_observation", "value": 0.88, "rationale": "No key size, curve or parameter set was observed; parameter strength cannot be assessed."},
      {"name": "classification_certainty", "value": 1.0, "rationale": "The algorithm family was identified from an exact name token."},
      {"name": "conflict_penalty", "value": 1.0, "rationale": "No conflict was detected in the supplied evidence."}
    ],
    "cap": null,
    "cap_applied": false
  },
  "observed_event": {
    "action": "Keygen Success",
    "action_raw": "Keygen Success",
    "event_type": 2,
    "actions_observed": ["Context Created", "Keygen Started", "Keygen Success"],
    "sequence_complete": true,
    "missing_sequence_steps": []
  },
  "operation": {"type": "key_generation", "success": true, "sequence_complete": true},
  "algorithm": {
    "raw": "RSA",
    "family": "RSA",
    "kind": "public-key",
    "quantum_exposure": "shor-vulnerable",
    "declared_scheme": null,
    "name_claims": {},
    "name_claims_verified": false,
    "unobserved_parameters": ["modulus_bits", "scheme"],
    "confidence": "high"
  },
  "key_parameters": {
    "observed": false,
    "verified": false,
    "source": "not-observed",
    "values": {},
    "name_claims": {},
    "unobserved": ["modulus_bits", "scheme"]
  },
  "library_identity": {"path": "/usr/lib/x86_64-linux-gnu/libcrypto.so.3", "resolved": true},
  "workload_identity": {"process_name": "openssl", "process_identity": "4242:900000", "process_resolved": true, "pod_name": "UNRESOLVED", "workload_resolved": false},
  "explanation": "A successful key generation was observed for RSA ('RSA'), whose security relies on integer factorisation. Keys from these families are exposed to a cryptographically relevant quantum computer (Shor's algorithm). The observation does not establish the key size, curve, scheme, usage, lifetime or protection of the generated key. HIGH therefore describes algorithm-level quantum exposure, not a confirmed exploit or a deployment-specific impact. No key parameters were observed; no statement about key strength or a specific padding scheme is made.",
  "recommendation": {
    "id": "REC-QF-R5-004",
    "priority": "high",
    "summary": "Plan a hybrid post-quantum migration for this RSA usage; the observation establishes algorithm-level quantum exposure, not the key's lifetime or criticality.",
    "migration_targets": [
      {"usage": "key_establishment", "from": "RSA", "to": ["ML-KEM (FIPS 203)"], "transition": "hybrid"},
      {"usage": "signatures", "from": "RSA", "to": ["ML-DSA (FIPS 204)", "SLH-DSA (FIPS 205)"], "transition": "hybrid"}
    ],
    "compliance_claim": null
  },
  "evidence_refs": ["obs-…", "event:ctx", "event:start", "event:ok"],
  "rules": [{"id": "QF-R5-004", "version": "1.0.0", "severity": "HIGH", "claim_scope": "algorithm-level quantum exposure", "primary": true}],
  "unknowns": ["key parameters not observed: modulus_bits, scheme", "pod/workload identity unresolved", "intended usage, key lifetime and protection", "RSA scheme and padding"],
  "limitations": ["Severity is an algorithm-level assessment of the observed evidence; it is not an exploit prediction or a measurement of key strength.", "No compliance, certification or overall-security conclusion follows from an algorithm or operation observation.", "The live agent observes OpenSSL key-generation entry and return, not key usage, storage, lifetime or protocol context."],
  "conflict": {"detected": false, "details": []}
}
```

Evidence references use `event:<event_id>` or a content hash for the raw event, a
rule reference `rule:<id>@<version>`, and an observation hash `obs-…`. The full
`evidence` array also carries a human-readable statement per event.

## 10. Integration with the existing control plane

Changes are additive:

- migration 6 adds `assessment TEXT` and `assessment_version TEXT` to `events`
  and `events_dedup_archive`; existing rows stay `NULL` rather than being
  reassessed with a newer ruleset;
- ingestion computes one assessment, stores the JSON, and keeps the historical
  `risk` column as the severity and `reason` as the severity reason;
- `GET /api/v1/events` decodes the stored assessment for consumers;
- SSE events carry the decoded assessment object;
- `GET /api/v1/risk/rules` exposes the catalogue, versions and hash;
- `POST /api/v1/assess` assesses one event or an explicit sequence without
  persisting it, and rejects verified-parameter claims from HTTP;
- `web_dashboard.calculate_risk(algo, action)` remains as a two-value
  compatibility wrapper over the engine.

`PQC_OBSERVED` is no longer produced. Historical rows that contain it remain
readable and the dashboard still styles the legacy badge.

## 11. Test cases and results

Command:

```bash
python3 -m unittest discover -s tests/phase5 -p 'test_*.py' -v
# or the full regression:
./tests/phase5/run_tests.sh
```

`83` Phase 5 tests pass. Prior suites remain green: Phase 0 `26`, Phase 1 `95`,
Phase 2 `17`, Phase 3 `49`.

| Required case | Observed result |
|---|---|
| RSA context creation | `QF-R5-001`, INFO, operation `algorithm_context`, no key claim |
| RSA key generation initiation | `QF-R5-002`, MEDIUM, sequence incomplete, confidence capped at medium |
| RSA key generation success | `QF-R5-004`, HIGH, Shor-vulnerable, scheme/size unobserved |
| ECC operations | `QF-R5-004`, HIGH for `EC`, `EC-P256`, `X25519`, `Ed25519` |
| ML-KEM observations | context INFO; success `QF-R5-005`, INFO, explicit no-compliance statement |
| ML-DSA observations | `QF-R5-005`, INFO, FIPS 204 label, no migration target |
| Unknown algorithms | `QF-R5-007`, UNKNOWN, unknown confidence, classify-first recommendation |
| Missing key sizes | explicit `observed: false`, `modulus_bits` unknown, parameter factor < 1, no CRITICAL claim |
| Incomplete event sequences | started-only MEDIUM; success-only HIGH but `keygen_started` reported missing |
| Conflicting evidence | `QF-R5-009`, UNKNOWN, outcome and algorithm conflicts enumerated |
| Unsupported cryptographic operations | `Sign` → `QF-R5-008`; AES keygen success → `QF-R5-006`; both UNKNOWN |

Additional tests cover: verified weak/strong parameters, input immutability,
determinism of assessment ids and confidence, ruleset hash reproducibility and
rule version integrity, schema validation of every assessment, legacy database
migration, duplicate ingestion, SSE payload shape, legacy events, and the
assessment endpoint's rejection paths.

Test files:

| File | Focus |
|---|---|
| `test_classification.py` | families, scheme/size non-inference, pre-standard names, merging |
| `test_normalization.py` | observed vs missing fields, sequence completeness, conflicts |
| `test_confidence.py` | factor names, thresholds, caps, determinism |
| `test_rules.py` | ids, semver, catalogue hash, version pinning |
| `test_assessment.py` | all required cases and schema validation |
| `test_integration.py` | ingestion, persistence, migration, API, SSE, compatibility |

## 12. Limitations and threats to validity

- **No key parameters in live evidence.** The agent observes only the algorithm
  name. Modulus size, curve, parameter set, scheme, usage, lifetime and key
  protection are unobserved. The assessment states this explicitly rather than
  inferring them.
- **Severity is algorithm-level.** HIGH does not mean a particular deployment is
  exploitable today, and INFO for a post-quantum family does not mean the
  deployment is secure or compliant.
- **No usage differentiation.** RSA encryption, RSA signatures and TLS
  handshake keys can all appear as generic RSA key generation. The engine does
  not guess which one occurred, so it cannot rank confidentiality lifetime
  against signature lifetime.
- **Equal severity for Shor-vulnerable families.** RSA and ECC both receive HIGH
  because the evidence does not distinguish their usage or lifetime. A different
  ranking would require evidence outside the current pipeline.
- **Confidence is ordinal.** The score is a deterministic summary of named
  evidence factors, not a calibrated probability. It is not comparable across
  different claims or rule versions.
- **Silent event loss is out of scope.** The engine assesses the events it
  receives. Ring-buffer drops or missing lifecycle events are visible as
  incomplete sequences, not as a coverage guarantee.
- **Verified parameters are an extension point.** Rule `QF-R5-010` is tested but
  no live agent path supplies verified parameters, so the CRITICAL branch has not
  been exercised on production observations.
- **Ruleset 1.0.0 is a baseline.** Thresholds (2048-bit RSA, 224-bit EC) and
  wording follow the cited standards but are not a substitute for an
  organization's cryptographic policy.
- **Naming is not configuration.** A name such as `ML-KEM-768` is a claim by the
  application, not proof of parameter validation, hybrid operation or key
  protection.

## 13. Phase boundary

Phase 5 stops here. The deliverables are the engine, the versioned assessment
schema, the additive control-plane integration, the test suite and this
evidence document. No optimization, agent modification, new observation source,
or later-phase work is included.
