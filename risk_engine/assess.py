"""Evidence-aware cryptographic risk assessment.

The engine keeps the observation pipeline untouched. It accepts the same raw
events the agent and bridge already produce, normalizes them into explicit
evidence, classifies the algorithm name, applies a versioned rule catalogue, and
returns an explainable assessment.

No rule maps ``RSA`` to a severity without considering the operation outcome,
the completeness of the lifecycle evidence, conflicts and what was actually
observed. No post-quantum observation is reported as safe or compliant.
"""

import hashlib
import json
import pathlib

from . import classify, normalize, recommend, rules
from .confidence import compute_confidence
from .normalize import (
    ACTION_CONTEXT,
    ACTION_FAILED,
    ACTION_STARTED,
    ACTION_SUCCESS,
    EvidenceError,
)
from .versions import (
    ASSESSMENT_VERSION,
    ENGINE_VERSION,
    RULESET_ID,
    RULESET_VERSION,
)

SCHEMA_PATH = (
    pathlib.Path(__file__).resolve().parent.parent
    / "schemas"
    / "assessment-v1.schema.json"
)

_RSA_MIN_BITS = 2048
_EC_MIN_FIELD_BITS = 224

_SEVERITY_REASON = {
    "QF-R5-001": (
        "INFO: an algorithm context was requested, but no key generation or "
        "other cryptographic outcome was observed."
    ),
    "QF-R5-002": (
        "MEDIUM: key generation was initiated but its outcome is unobserved, "
        "so potential exposure is unresolved rather than confirmed."
    ),
    "QF-R5-003": (
        "LOW: the observed key generation reported failure, and no key "
        "material is indicated by the evidence."
    ),
    "QF-R5-004": (
        "HIGH: a key was generated successfully for an asymmetric family that "
        "is exposed to quantum cryptanalysis; key size, scheme, usage and "
        "lifetime were not observed."
    ),
    "QF-R5-005": (
        "INFO: a post-quantum family was observed. The event is not a "
        "vulnerability indicator, and it is not evidence of compliance or "
        "overall security."
    ),
    "QF-R5-006": (
        "UNKNOWN: a key-generation success was attributed to a family this "
        "instrument does not treat as public-key key generation."
    ),
    "QF-R5-007": (
        "UNKNOWN: the algorithm family could not be identified, so no "
        "exposure direction is justified."
    ),
    "QF-R5-008": (
        "UNKNOWN: the observation is outside the supported key-generation "
        "lifecycle, so no risk inference is made."
    ),
    "QF-R5-009": (
        "UNKNOWN: the evidence is contradictory and no single outcome can be "
        "established."
    ),
    "QF-R5-010": (
        "CRITICAL: verified key parameters fall below the documented minimum "
        "for this family."
    ),
}


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


def _assessment_id(observation, rule, severity, key_parameters):
    return (
        "asm-"
        + hashlib.sha256(
            _canonical(
                {
                    "ruleset_hash": rules.RULESET_HASH,
                    "evidence_ref": observation["evidence_ref"],
                    "event_ids": observation["event_ids"],
                    "rule": rule.id,
                    "rule_version": rule.version,
                    "severity": severity,
                    "parameters": key_parameters,
                }
            ).encode()
        ).hexdigest()[:16]
    )


def _weak_parameters(algorithm, key_parameters):
    """Return a reason string when verified parameters are below minimum."""
    if not key_parameters.get("verified"):
        return None
    values = key_parameters.get("values") or {}
    family = algorithm.get("family")

    if family == "RSA":
        bits = values.get("modulus_bits")
        if isinstance(bits, int) and bits < _RSA_MIN_BITS:
            return f"verified RSA modulus of {bits} bits is below {_RSA_MIN_BITS}"
    if family in ("ECC", "XDH", "EdDSA", "DSA"):
        bits = values.get("field_bits")
        if isinstance(bits, int) and bits < _EC_MIN_FIELD_BITS:
            return (
                f"verified field size of {bits} bits is below "
                f"{_EC_MIN_FIELD_BITS}"
            )
        bits = values.get("modulus_bits")
        if family == "DSA" and isinstance(bits, int) and bits < 2048:
            return f"verified DSA modulus of {bits} bits is below 2048"
    return None


def _select_rule(observation, weak_parameter_reason):
    if observation["conflict"]:
        return rules.rule("QF-R5-009")

    supported = [
        event for event in observation["events"] if event["supported_action"]
    ]
    if not supported:
        return rules.rule("QF-R5-008")

    action = observation["action"]
    family = observation["algorithm"]["family"]
    exposure = observation["algorithm"]["quantum_exposure"]

    if weak_parameter_reason and observation["success"] is True:
        return rules.rule("QF-R5-010")
    if action == ACTION_SUCCESS:
        if exposure == "shor-vulnerable":
            return rules.rule("QF-R5-004")
        if exposure == "not-shor-vulnerable":
            return rules.rule("QF-R5-005")
        if observation["algorithm"]["kind"] in ("symmetric", "digest"):
            return rules.rule("QF-R5-006")
        return rules.rule("QF-R5-007")
    if action == ACTION_FAILED:
        return rules.rule("QF-R5-003")
    if action == ACTION_STARTED:
        return rules.rule("QF-R5-002")
    if action == ACTION_CONTEXT:
        return rules.rule("QF-R5-001")
    if family == "unknown":
        return rules.rule("QF-R5-007")
    return rules.rule("QF-R5-008")


def _explain(rule, observation, weak_parameter_reason):
    family = observation["algorithm"]["family"]
    raw = observation["algorithm"]["raw"]
    exposure = observation["algorithm"]["quantum_exposure"]
    params = observation["key_parameters"]

    if rule.id == "QF-R5-004":
        hardness = observation["algorithm"].get("hardness") or (
            "factoring or discrete logarithms"
        )
        parts = [
            f"A successful key generation was observed for {family} "
            f"({raw!r}), whose security relies on {hardness}.",
            "Keys from these families are exposed to a cryptographically "
            "relevant quantum computer (Shor's algorithm).",
            "The observation does not establish the key size, curve, scheme, "
            "usage, lifetime or protection of the generated key.",
            "HIGH therefore describes algorithm-level quantum exposure, not a "
            "confirmed exploit or a deployment-specific impact.",
        ]
        if params["observed"]:
            parts.append(
                f"Reported key parameters: {_canonical(params['values'])}."
            )
        else:
            parts.append(
                "No key parameters were observed; no statement about key "
                "strength or a specific padding scheme is made."
            )
        return " ".join(parts)

    if rule.id == "QF-R5-005":
        return (
            f"A successful key generation was observed for post-quantum "
            f"family {family} ({raw!r}). This confirms that the algorithm "
            "family was used by the observed process. It does not demonstrate "
            "correct parameter selection, hybrid operation, side-channel "
            "resistance, key protection, interoperability or compliance with "
            "any standard. The event is classified INFO because the "
            "observation itself is not a vulnerability indicator; no 'safe', "
            "'secure' or 'compliant' conclusion follows."
        )

    if rule.id == "QF-R5-002":
        return (
            f"A key generation was started for {family} ({raw!r}) but the "
            "supplied evidence contains no Keygen Success or Keygen Failed "
            "event. Key material may or may not exist, so the assessment "
            "reports unresolved potential exposure rather than a confirmed "
            "key."
        )

    if rule.id == "QF-R5-001":
        return (
            f"An algorithm context was created for {family} ({raw!r}). "
            "Context creation shows that the process requested the algorithm; "
            "it does not show that key material was generated or that a "
            "cryptographic operation succeeded. INFO is therefore the correct "
            "severity for this event alone."
        )

    if rule.id == "QF-R5-003":
        return (
            f"The observed key generation for {family} ({raw!r}) reported "
            "failure. The evidence does not indicate usable key material. A "
            "failure is not evidence that a security control is in place; it "
            "may instead indicate misconfiguration or unsupported input. LOW "
            "reflects the absence of a generated key, not a positive control."
        )

    if rule.id == "QF-R5-006":
        return (
            f"A key-generation success was attributed to {family} ({raw!r}), "
            f"which this instrument classifies as {observation['algorithm']['kind']} "
            "rather than public-key key generation. The event may be "
            "misattributed or the classifier may lack coverage. No risk "
            "direction is inferred while the observation is inconsistent."
        )

    if rule.id == "QF-R5-007":
        if raw is None:
            subject = "No algorithm name was observed."
        else:
            subject = (
                f"The observed algorithm name {raw!r} is not in the current "
                "classifier."
            )
        return (
            subject
            + " Its family, quantum exposure and supported operation "
            "semantics are unknown, so no severity above UNKNOWN is justified. "
            "This is missing intelligence, not evidence of safety or of risk."
        )

    if rule.id == "QF-R5-008":
        raw_action = observation["events"][0]["action_raw"] if observation[
            "events"
        ] else None
        return (
            f"The observed action {raw_action!r} is outside the supported "
            "key-generation lifecycle. QFense makes no cryptographic risk "
            "inference from an operation it does not instrument."
        )

    if rule.id == "QF-R5-009":
        details = "; ".join(
            conflict["detail"] for conflict in observation["conflicts"]
        )
        return (
            "The supplied evidence conflicts: "
            + details
            + " No single outcome or algorithm can be trusted until the "
            "conflict is resolved, so the assessment is UNKNOWN."
        )

    if rule.id == "QF-R5-010":
        return (
            f"Verified key parameters for {family} ({raw!r}) are weak: "
            f"{weak_parameter_reason}. CRITICAL reflects a confirmed parameter "
            "weakness in the supplied evidence. The live agent does not "
            "observe key parameters, so this conclusion depends on separately "
            "verified evidence."
        )

    return (
        f"The observation for {family} ({raw!r}) produced severity {rule.severity}."
    )


def _evidence(observation, rule):
    evidence = []
    for event in observation["events"]:
        statement_parts = []
        if event["action"]:
            statement_parts.append(f"action={event['action']!r}")
        else:
            statement_parts.append(f"action={event['action_raw']!r} (unsupported)")
        statement_parts.append(f"algorithm={event['algorithm_raw']!r}")
        if event["success"] is not None:
            statement_parts.append(f"success={event['success']}")
        if event["library"]["resolved"]:
            statement_parts.append(f"library={event['library']['path']!r}")
        if event["workload"]["process_identity"]:
            statement_parts.append(
                f"process_identity={event['workload']['process_identity']!r}"
            )
        evidence.append(
            {
                "ref": event["evidence_ref"],
                "event_id": event["event_id"],
                "kind": "raw_event",
                "statement": ", ".join(statement_parts),
                "observed_action": event["action_raw"],
                "observed_algorithm": event["algorithm_raw"],
                "event_type": event["event_type"],
                "schema_version": event["schema_version"],
            }
        )
    evidence.append(
        {
            "ref": f"rule:{rule.id}@{rule.version}",
            "event_id": None,
            "kind": "rule",
            "statement": (
                f"{rule.id} v{rule.version} selected for claim scope "
                f"{rule.claim_scope!r}."
            ),
            "observed_action": None,
            "observed_algorithm": None,
            "event_type": None,
            "schema_version": None,
        }
    )
    return evidence


def _unknowns(observation, rule):
    unknown = []
    parameters = observation["key_parameters"]
    if not parameters["observed"]:
        names = parameters["unobserved"]
        if names:
            unknown.append(
                "key parameters not observed: " + ", ".join(names)
            )
    elif not parameters["verified"]:
        unknown.append("supplied key parameters are unverified")

    if observation["missing_sequence_steps"]:
        unknown.append(
            "lifecycle steps not observed: "
            + ", ".join(observation["missing_sequence_steps"])
        )
    if not observation["identity"]["library_resolved"]:
        unknown.append("library identity unresolved")
    if not observation["identity"]["workload_resolved"]:
        unknown.append("pod/workload identity unresolved")
    if rule.id in ("QF-R5-004", "QF-R5-005"):
        unknown.append("intended usage, key lifetime and protection")
    if rule.id == "QF-R5-004" and observation["algorithm"]["family"] == "RSA":
        unknown.append("RSA scheme and padding")
    if rule.id == "QF-R5-005":
        unknown.append("parameter set, hybrid mode and compliance status")
    if rule.id == "QF-R5-009":
        unknown.append("the single true operation outcome")
    if rule.id == "QF-R5-006":
        unknown.append("whether the event was misattributed")
    return unknown


def _limitations(observation, rule):
    limitations = [
        "Severity is an algorithm-level assessment of the observed evidence; "
        "it is not an exploit prediction or a measurement of key strength.",
        "No compliance, certification or overall-security conclusion follows "
        "from an algorithm or operation observation.",
        "The live agent observes OpenSSL key-generation entry and return, not "
        "key usage, storage, lifetime or protocol context.",
    ]
    if observation["key_parameters"]["name_claims"]:
        limitations.append(
            "Parameter-looking tokens in the algorithm name are unverified "
            "name claims and were not used to decide severity."
        )
    if rule.id == "QF-R5-005":
        limitations.append(
            "A post-quantum family observation is not evidence that the "
            "deployment is correctly configured, hybrid, or compliant."
        )
    return limitations


def assess_events(raw_events, parameters=None):
    """Assess one observation made of one or more raw events.

    ``parameters`` is an optional trusted, verified parameter observation.
    The live agent never supplies it, so normal pipeline assessments report
    key parameters as unobserved.
    """
    observation = normalize.normalize_evidence(raw_events, parameters=parameters)
    weak_parameter_reason = _weak_parameters(
        observation["algorithm"], observation["key_parameters"]
    )
    rule = _select_rule(observation, weak_parameter_reason)
    confidence = compute_confidence(observation, rule)
    severity = rule.severity
    explanation = _explain(rule, observation, weak_parameter_reason)
    severity_reason = _SEVERITY_REASON[rule.id]
    recommendation = recommend.recommend(rule.id, observation)

    assessment = {
        "assessment_id": _assessment_id(
            observation, rule, severity, observation["key_parameters"]
        ),
        "assessment_version": ASSESSMENT_VERSION,
        "engine_version": ENGINE_VERSION,
        "ruleset": {
            "id": RULESET_ID,
            "version": RULESET_VERSION,
            "hash": rules.RULESET_HASH,
        },
        "rule_version": rule.version,
        "severity": severity,
        "severity_reason": severity_reason,
        "confidence": confidence,
        "observed_event": {
            "action": observation["action"],
            "action_raw": observation["primary_event"]["action_raw"],
            "event_type": observation["primary_event"]["event_type"],
            "observed_at": observation["primary_event"]["observed_at"],
            "timestamp_monotonic_ns": observation["primary_event"][
                "timestamp_monotonic_ns"
            ],
            "actions_observed": observation["actions_observed"],
            "sequence_complete": observation["sequence_complete"],
            "missing_sequence_steps": observation["missing_sequence_steps"],
            "operation_id": observation["operation_id"],
        },
        "operation": {
            "type": observation["operation_type"],
            "success": observation["success"],
            "sequence_complete": observation["sequence_complete"],
        },
        "algorithm": observation["algorithm"],
        "key_parameters": observation["key_parameters"],
        "library_identity": observation["library_identity"],
        "workload_identity": observation["workload_identity"],
        "explanation": explanation,
        "recommendation": recommendation,
        "evidence": _evidence(observation, rule),
        "evidence_refs": [observation["evidence_ref"]]
        + observation["evidence_refs"],
        "observation_ref": observation["evidence_ref"],
        "rules": [
            {
                "id": rule.id,
                "version": rule.version,
                "title": rule.title,
                "severity": rule.severity,
                "claim_scope": rule.claim_scope,
                "primary": True,
            }
        ],
        "unknowns": _unknowns(observation, rule),
        "limitations": _limitations(observation, rule),
        "conflict": (
            {
                "detected": True,
                "details": observation["conflicts"],
            }
            if observation["conflict"]
            else {"detected": False, "details": []}
        ),
    }
    return assessment


def assess_event(raw_event, parameters=None):
    """Assess a single raw event."""
    return assess_events([raw_event], parameters=parameters)


def ruleset_manifest():
    """Return the versioned catalogue for API and documentation use."""
    return rules.manifest()


def validate_assessment(document):
    """Validate an assessment against the versioned JSON schema.

    Imported lazily so ingestion does not pay schema-loading cost on every
    event. Tests and exporters use this to prove the output contract.
    """
    import jsonschema

    with SCHEMA_PATH.open("r", encoding="utf-8") as handle:
        schema = json.load(handle)
    jsonschema.Draft7Validator.check_schema(schema)
    jsonschema.validate(document, schema)
    return True


__all__ = [
    "EvidenceError",
    "assess_event",
    "assess_events",
    "classify",
    "normalize",
    "ruleset_manifest",
    "validate_assessment",
]
