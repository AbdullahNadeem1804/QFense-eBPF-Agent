"""Deterministic confidence methodology.

Confidence describes how strongly the supplied evidence supports the
assessment's claim. It is ordinal, not a probability of compromise, and it is
built from named, inspectable factors:

1. evidence strength of the matched rule's claim;
2. sequence completeness;
3. identity resolution (process, library, workload);
4. parameter observation (verified, name-only, or absent);
5. classification certainty;
6. conflict penalty;
7. an explicit per-rule cap when the evidence cannot support a stronger claim.

The same inputs always produce the same score and label.
"""

from .versions import CONFIDENCE_METHODOLOGY_VERSION, CONFIDENCE_RANK

_MATERIAL_CLAIMS = {
    "algorithm-level quantum exposure",
    "post-quantum family observation",
    "verified parameter weakness",
}


def _factor(name, value, rationale):
    return {"name": name, "value": round(float(value), 4), "rationale": rationale}


def _sequence_factor(observation, rule):
    started = observation["has_started"]
    context = observation["has_context"]
    outcome = observation["has_outcome"]
    if rule.claim_scope == "algorithm intent only":
        return _factor(
            "sequence_completeness",
            1.0,
            "The context-creation claim is fully supported by its own event.",
        )
    if rule.claim_scope == "unresolved potential exposure":
        value = 1.0 if context else 0.92
        return _factor(
            "sequence_completeness",
            value,
            "Initiation was observed; the outcome is missing, which is the "
            "condition this rule describes.",
        )
    if rule.claim_scope in ("unsupported observation", "unresolved conflict"):
        return _factor(
            "sequence_completeness",
            1.0,
            "Sequence completeness does not strengthen an unsupported or "
            "conflicting observation.",
        )
    if outcome and started and context:
        return _factor(
            "sequence_completeness",
            1.0,
            "Context creation, key-generation initiation and outcome were all "
            "observed.",
        )
    if outcome and started:
        return _factor(
            "sequence_completeness",
            0.95,
            "Initiation and outcome were observed; no separate context event "
            "was supplied.",
        )
    if outcome and context:
        return _factor(
            "sequence_completeness",
            0.90,
            "An outcome and a context event were observed, but the initiation "
            "probe did not fire in the supplied evidence.",
        )
    if outcome:
        return _factor(
            "sequence_completeness",
            0.85,
            "Only the outcome event was supplied; initiation and context were "
            "not observed.",
        )
    return _factor(
        "sequence_completeness",
        0.92,
        "The claim rests on the available lifecycle events.",
    )


def _identity_factor(observation):
    identity = observation["identity"]
    resolved = sum(
        bool(identity[key])
        for key in ("process_resolved", "library_resolved", "workload_resolved")
    )
    value = 0.85 + 0.05 * resolved
    rationale = (
        f"{resolved} of 3 identity dimensions resolved (process, library, "
        "workload). Unresolved identity does not invalidate the event, but it "
        "limits attribution."
    )
    return _factor("identity_resolution", value, rationale)


def _parameter_factor(observation, rule):
    if rule.claim_scope not in _MATERIAL_CLAIMS:
        return _factor(
            "parameter_observation",
            1.0,
            "This claim does not depend on key parameters.",
        )
    parameters = observation["key_parameters"]
    if parameters["verified"]:
        return _factor(
            "parameter_observation",
            1.0,
            "Key parameters were supplied as verified evidence.",
        )
    if parameters["name_claims"]:
        return _factor(
            "parameter_observation",
            0.92,
            "The algorithm name contains parameter-looking tokens, but they are "
            "unverified name claims, not observed key parameters.",
        )
    return _factor(
        "parameter_observation",
        0.88,
        "No key size, curve or parameter set was observed; parameter strength "
        "cannot be assessed.",
    )


_CLASSIFICATION_FACTORS = {
    "high": (1.0, "The algorithm family was identified from an exact name token."),
    "medium": (0.90, "The algorithm family was identified heuristically."),
    "low": (0.75, "The algorithm family identification is weak."),
    "unknown": (0.65, "The algorithm family could not be identified."),
}


def _classification_factor(observation):
    classification = observation["algorithm"]
    confidence = classification.get("confidence", "unknown")
    value, rationale = _CLASSIFICATION_FACTORS.get(
        confidence, _CLASSIFICATION_FACTORS["unknown"]
    )
    return _factor(
        "classification_certainty",
        value,
        rationale + f" Observed name: {classification.get('raw')!r}.",
    )


def _conflict_factor(observation):
    if observation.get("conflict"):
        return _factor(
            "conflict_penalty",
            0.50,
            "Conflicting or inconsistent evidence is present; the assessment "
            "cannot resolve a single outcome.",
        )
    return _factor(
        "conflict_penalty",
        1.0,
        "No conflict was detected in the supplied evidence.",
    )


def _label(score):
    if score >= 0.80:
        return "high"
    if score >= 0.60:
        return "medium"
    if score >= 0.40:
        return "low"
    return "unknown"


def compute_confidence(observation, rule):
    factors = [
        _factor(
            "evidence_strength",
            rule.evidence_strength,
            f"{rule.id} describes the claim {rule.claim_scope!r}.",
        ),
        _sequence_factor(observation, rule),
        _identity_factor(observation),
        _parameter_factor(observation, rule),
        _classification_factor(observation),
        _conflict_factor(observation),
    ]

    score = 1.0
    for factor in factors:
        score *= factor["value"]
    score = round(score, 4)
    label = _label(score)

    cap = rule.confidence_cap
    cap_applied = False
    if cap and CONFIDENCE_RANK[label] > CONFIDENCE_RANK[cap]:
        label = cap
        cap_applied = True

    return {
        "label": label,
        "score": score,
        "methodology_version": CONFIDENCE_METHODOLOGY_VERSION,
        "factors": factors,
        "cap": cap,
        "cap_applied": cap_applied,
        "interpretation": (
            "Confidence describes the strength and completeness of the "
            "evidence for the stated claim. It is not the probability that a "
            "system is compromised, and it does not measure key strength."
        ),
    }
