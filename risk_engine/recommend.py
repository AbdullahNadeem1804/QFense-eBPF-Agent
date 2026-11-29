"""Migration and verification recommendations.

Recommendations are attached to a rule and refined by the observed algorithm
family. They describe a defensible next step, not a compliance verdict. In
particular, observing a post-quantum family produces verification work, never a
"migrated" or "compliant" statement.
"""

RECOMMENDATION_VERSION = "1.0.0"

_FAMILY_TARGETS = {
    "RSA": {
        "key_establishment": ["ML-KEM (FIPS 203)"],
        "signatures": ["ML-DSA (FIPS 204)", "SLH-DSA (FIPS 205)"],
    },
    "ECC": {
        "key_establishment": ["ML-KEM (FIPS 203)"],
        "signatures": ["ML-DSA (FIPS 204)", "SLH-DSA (FIPS 205)"],
    },
    "XDH": {
        "key_establishment": ["ML-KEM (FIPS 203)"],
        "signatures": [],
    },
    "EdDSA": {
        "key_establishment": [],
        "signatures": ["ML-DSA (FIPS 204)", "SLH-DSA (FIPS 205)"],
    },
    "DH": {
        "key_establishment": ["ML-KEM (FIPS 203)"],
        "signatures": [],
    },
    "DSA": {
        "key_establishment": [],
        "signatures": ["ML-DSA (FIPS 204)", "SLH-DSA (FIPS 205)"],
    },
    "ML-KEM": {"key_establishment": [], "signatures": []},
    "ML-DSA": {"key_establishment": [], "signatures": []},
    "SLH-DSA": {"key_establishment": [], "signatures": []},
    "FN-DSA": {"key_establishment": [], "signatures": []},
}

_FAMILY_NOTES = {
    "RSA": (
        "Determine whether the key is used for key establishment/encryption, "
        "signatures, or both before choosing a target; a generic RSA "
        "key-generation event does not identify the scheme."
    ),
    "ECC": (
        "Determine whether the key is used for ECDH key agreement or ECDSA "
        "signatures; the observed name does not identify the curve or usage."
    ),
    "XDH": "X25519/X448 is used for key agreement; the peer and protocol are not observed.",
    "EdDSA": "Ed25519/Ed448 is used for signatures; the protocol is not observed.",
    "DH": "Finite-field Diffie-Hellman is used for key agreement; the group is not observed.",
    "DSA": "DSA is used for signatures; the parameter set is not observed.",
}

_PRIORITY_BY_RULE = {
    "QF-R5-001": "none",
    "QF-R5-002": "medium",
    "QF-R5-003": "low",
    "QF-R5-004": "high",
    "QF-R5-005": "medium",
    "QF-R5-006": "low",
    "QF-R5-007": "low",
    "QF-R5-008": "low",
    "QF-R5-009": "medium",
    "QF-R5-010": "critical",
}

_ACTIONS_BY_RULE = {
    "QF-R5-001": (
        "No key-generation action is required from this event alone.",
        "Correlate the context with later lifecycle events before recording an asset.",
    ),
    "QF-R5-002": (
        "Verify whether the operation completed by collecting the missing outcome event.",
        "Do not record a generated key as confirmed until a success event is observed.",
    ),
    "QF-R5-003": (
        "Confirm that the failure was expected and not caused by misconfiguration.",
        "A failed key generation is not evidence that a control is in place.",
    ),
    "QF-R5-004": (
        "Inventory where this key family is used and how long the key material must remain confidential.",
        "Prioritise long-lived confidentiality and signing keys for a hybrid post-quantum migration.",
        "Keep classical algorithms during transition where interoperability requires them.",
    ),
    "QF-R5-005": (
        "Verify the observed parameter set, hybrid mode and key protection against policy.",
        "Confirm that the post-quantum path is actually used by the workload, not merely available.",
        "Do not report compliance or overall security from this observation alone.",
    ),
    "QF-R5-006": (
        "Check whether the algorithm was classified correctly from the observed name.",
        "Treat the event as an instrumentation or attribution issue until resolved.",
    ),
    "QF-R5-007": (
        "Extend the classifier with the observed algorithm name before drawing a risk conclusion.",
        "Collect additional evidence and re-assess; no migration target is inferred.",
    ),
    "QF-R5-008": (
        "Confirm that the event action is supported by the current agent and bridge.",
        "No cryptographic risk conclusion is made from an unsupported observation.",
    ),
    "QF-R5-009": (
        "Resolve the conflicting evidence before acting on any single outcome.",
        "Check event attribution, duplicate delivery and probe ordering.",
    ),
    "QF-R5-010": (
        "Rotate or reissue the affected key material with parameters that meet policy.",
        "Verify the parameter observation independently before remediation.",
    ),
}


def _targets_for(family):
    targets = _FAMILY_TARGETS.get(family)
    if not targets:
        return []
    entries = []
    for usage in ("key_establishment", "signatures"):
        options = targets[usage]
        if not options:
            continue
        entries.append(
            {
                "usage": usage,
                "from": family,
                "to": list(options),
                "transition": "hybrid",
            }
        )
    return entries


def recommend(rule_id, observation):
    """Build the recommendation for a matched rule and observation."""
    family = observation["algorithm"]["family"]
    priority = _PRIORITY_BY_RULE.get(rule_id, "low")
    actions = list(_ACTIONS_BY_RULE.get(rule_id, ()))

    if rule_id == "QF-R5-004":
        summary = (
            "Plan a hybrid post-quantum migration for this "
            f"{family} usage; the observation establishes algorithm-level "
            "quantum exposure, not the key's lifetime or criticality."
        )
        if family in _FAMILY_NOTES:
            actions.insert(0, _FAMILY_NOTES[family])
        migration_targets = _targets_for(family)
        scope = "algorithm family only"
    elif rule_id == "QF-R5-005":
        summary = (
            "Verify that the observed post-quantum deployment matches policy. "
            "The observation alone does not establish compliance or security."
        )
        actions.append(
            "Record the family and parameter set, and retain the classical "
            "fallback plan; no safety claim follows from this event."
        )
        migration_targets = []
        scope = "observed family only"
    elif rule_id == "QF-R5-002":
        summary = (
            "Collect the missing outcome before treating a key as generated. "
            "The current evidence shows initiation only."
        )
        migration_targets = []
        scope = "incomplete sequence"
    elif rule_id == "QF-R5-007":
        summary = (
            "Classify the observed algorithm name before making any risk or "
            "migration decision."
        )
        migration_targets = []
        scope = "unclassified observation"
    elif rule_id == "QF-R5-009":
        summary = (
            "Resolve the conflict in the evidence; no severity above UNKNOWN "
            "can be justified until a single outcome is established."
        )
        migration_targets = []
        scope = "conflicting evidence"
    elif rule_id == "QF-R5-010":
        summary = (
            "Replace the verified weak parameters and re-observe the operation."
        )
        migration_targets = _targets_for(family)
        scope = "verified parameters"
    elif rule_id == "QF-R5-003":
        summary = (
            "Confirm the failure is expected; no usable key material is "
            "indicated by the evidence."
        )
        migration_targets = []
        scope = "failed operation"
    elif rule_id == "QF-R5-001":
        summary = (
            "No action from context creation alone; correlate with later "
            "lifecycle events."
        )
        migration_targets = []
        scope = "algorithm intent"
    elif rule_id == "QF-R5-006":
        summary = (
            "Confirm the algorithm classification; the key-generation "
            "attribution is inconsistent with this family."
        )
        migration_targets = []
        scope = "inconsistent observation"
    else:
        summary = "Confirm that the observation is supported before acting."
        migration_targets = []
        scope = "unsupported observation"

    return {
        "id": f"REC-{rule_id}",
        "version": RECOMMENDATION_VERSION,
        "priority": priority,
        "summary": summary,
        "actions": actions,
        "migration_targets": migration_targets,
        "scope": scope,
        "compliance_claim": None,
    }
