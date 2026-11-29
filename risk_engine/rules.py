"""Versioned risk rule catalogue.

A rule decides whether an observation matches; it does not decide confidence by
itself and it never maps an algorithm family to a severity on its own. Each
rule declares:

* ``claim_scope`` - what the severity is about;
* ``conditions`` - the evidence conditions, kept machine-readable for the
  ruleset hash and for documentation;
* ``evidence_strength`` - the starting confidence factor for the evidence kind;
* ``confidence_cap`` - an upper bound when the claim cannot be stronger than
  the evidence (for example an incomplete sequence);
* ``recommendation_id`` - the migration/verification guidance to attach.

Changing any of these fields requires a new rule version and a new ruleset
version. ``ruleset_hash`` pins the exact catalogue so an assessment can be
reproduced later.
"""

import hashlib
import json

from .versions import RULESET_CHANGELOG, RULESET_ID, RULESET_VERSION


class Rule:
    __slots__ = (
        "id",
        "version",
        "title",
        "description",
        "severity",
        "claim_scope",
        "conditions",
        "evidence_strength",
        "confidence_cap",
        "recommendation_id",
    )

    def __init__(
        self,
        rule_id,
        version,
        title,
        description,
        severity,
        claim_scope,
        conditions,
        evidence_strength,
        confidence_cap=None,
        recommendation_id=None,
    ):
        self.id = rule_id
        self.version = version
        self.title = title
        self.description = description
        self.severity = severity
        self.claim_scope = claim_scope
        self.conditions = dict(conditions)
        self.evidence_strength = float(evidence_strength)
        self.confidence_cap = confidence_cap
        self.recommendation_id = recommendation_id or rule_id

    def metadata(self):
        """Canonical, JSON-friendly rule definition used for the hash."""
        return {
            "id": self.id,
            "version": self.version,
            "title": self.title,
            "description": self.description,
            "severity": self.severity,
            "claim_scope": self.claim_scope,
            "conditions": self.conditions,
            "evidence_strength": self.evidence_strength,
            "confidence_cap": self.confidence_cap,
            "recommendation_id": self.recommendation_id,
        }

    def as_dict(self):
        return self.metadata()


RULES = (
    Rule(
        rule_id="QF-R5-001",
        version="1.0.0",
        title="Algorithm context requested without key generation",
        description=(
            "An OpenSSL algorithm context was created. Context creation "
            "expresses intent to use an algorithm; it does not show that key "
            "material exists or that a cryptographic operation succeeded."
        ),
        severity="INFO",
        claim_scope="algorithm intent only",
        conditions={
            "actions_observed": ["Context Created"],
            "no_keygen_outcome": True,
        },
        evidence_strength=0.80,
        recommendation_id="QF-R5-001",
    ),
    Rule(
        rule_id="QF-R5-002",
        version="1.0.0",
        title="Key generation started with no observed outcome",
        description=(
            "A key generation entry probe fired, but the supplied evidence has "
            "no Keygen Success or Keygen Failed event. Key material may or may "
            "not exist, so the potential exposure is unresolved rather than "
            "confirmed."
        ),
        severity="MEDIUM",
        claim_scope="unresolved potential exposure",
        conditions={
            "actions_observed_contains": "Keygen Started",
            "no_keygen_outcome": True,
        },
        evidence_strength=0.85,
        confidence_cap="medium",
        recommendation_id="QF-R5-002",
    ),
    Rule(
        rule_id="QF-R5-003",
        version="1.0.0",
        title="Key generation reported failure",
        description=(
            "The key generation return probe reported failure, so the evidence "
            "does not indicate usable key material. A failure is not a security "
            "control and may indicate misconfiguration or unsupported input."
        ),
        severity="LOW",
        claim_scope="failed operation",
        conditions={"actions_observed_contains": "Keygen Failed"},
        evidence_strength=0.95,
        recommendation_id="QF-R5-003",
    ),
    Rule(
        rule_id="QF-R5-004",
        version="1.0.0",
        title="Successful key generation for a Shor-vulnerable family",
        description=(
            "A key was generated successfully for an asymmetric family whose "
            "security depends on integer factorisation or discrete logarithms. "
            "Those families are exposed to a cryptographically relevant quantum "
            "computer. The observation does not establish key size, scheme, "
            "usage, lifetime or protection, so this is an algorithm-level "
            "severity rather than a deployment-specific exploit prediction."
        ),
        severity="HIGH",
        claim_scope="algorithm-level quantum exposure",
        conditions={
            "action": "Keygen Success",
            "family_quantum_exposure": "shor-vulnerable",
        },
        evidence_strength=0.95,
        recommendation_id="QF-R5-004",
    ),
    Rule(
        rule_id="QF-R5-005",
        version="1.0.0",
        title="Post-quantum key-generation family observed",
        description=(
            "A successful key generation was observed for a post-quantum "
            "family. This confirms that the family was used; it does not "
            "demonstrate correct parameter selection, hybrid operation, "
            "side-channel resistance, key protection, interoperability or "
            "compliance. No safety or compliance conclusion follows."
        ),
        severity="INFO",
        claim_scope="post-quantum family observation",
        conditions={
            "action": "Keygen Success",
            "family_quantum_exposure": "not-shor-vulnerable",
        },
        evidence_strength=0.95,
        recommendation_id="QF-R5-005",
    ),
    Rule(
        rule_id="QF-R5-006",
        version="1.0.0",
        title="Key-generation success for a non-public-key family",
        description=(
            "A key-generation success was attributed to a symmetric or digest "
            "algorithm family, which this instrument does not treat as public-key "
            "key generation. The evidence may be misattributed or the "
            "classification may be incomplete; no risk direction is inferred."
        ),
        severity="UNKNOWN",
        claim_scope="inconsistent or unsupported observation",
        conditions={
            "action": "Keygen Success",
            "family_kind_in": ["symmetric", "digest"],
        },
        evidence_strength=0.40,
        confidence_cap="low",
        recommendation_id="QF-R5-006",
    ),
    Rule(
        rule_id="QF-R5-007",
        version="1.0.0",
        title="Unknown algorithm family",
        description=(
            "The observed algorithm name is not in the classifier. Quantum "
            "exposure, operation semantics and migration target are unknown."
        ),
        severity="UNKNOWN",
        claim_scope="unclassified algorithm",
        conditions={"family": "unknown"},
        evidence_strength=0.50,
        confidence_cap="low",
        recommendation_id="QF-R5-007",
    ),
    Rule(
        rule_id="QF-R5-008",
        version="1.0.0",
        title="Unsupported action or operation",
        description=(
            "The event action is outside the key-generation lifecycle that the "
            "agent instruments, or no usable action was present. No risk "
            "inference is made from an unsupported observation."
        ),
        severity="UNKNOWN",
        claim_scope="unsupported observation",
        conditions={
            "action_not_in": [
                "Context Created",
                "Keygen Started",
                "Keygen Success",
                "Keygen Failed",
            ]
        },
        evidence_strength=0.35,
        confidence_cap="low",
        recommendation_id="QF-R5-008",
    ),
    Rule(
        rule_id="QF-R5-009",
        version="1.0.0",
        title="Conflicting evidence",
        description=(
            "The supplied evidence contains mutually incompatible observations "
            "(for example success and failure for one operation, or more than "
            "one algorithm family). No single outcome can be trusted."
        ),
        severity="UNKNOWN",
        claim_scope="unresolved conflict",
        conditions={"conflict": True},
        evidence_strength=0.30,
        confidence_cap="low",
        recommendation_id="QF-R5-009",
    ),
    Rule(
        rule_id="QF-R5-010",
        version="1.0.0",
        title="Verified weak public-key parameters",
        description=(
            "Key parameters were supplied as verified evidence and fall below "
            "the documented minimum for the algorithm family. The live agent "
            "does not observe key parameters, so this rule never fires on "
            "unmodified agent events."
        ),
        severity="CRITICAL",
        claim_scope="verified parameter weakness",
        conditions={
            "key_parameters.verified": True,
            "parameters_below_minimum": True,
        },
        evidence_strength=0.95,
        recommendation_id="QF-R5-010",
    ),
)

RULES_BY_ID = {rule.id: rule for rule in RULES}


def _canonical_rules():
    return [
        rule.metadata()
        for rule in sorted(RULES, key=lambda item: item.id)
    ]


RULESET_HASH = "sha256:" + hashlib.sha256(
    json.dumps(
        {
            "ruleset_id": RULESET_ID,
            "ruleset_version": RULESET_VERSION,
            "rules": _canonical_rules(),
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode()
).hexdigest()


def rule(rule_id):
    try:
        return RULES_BY_ID[rule_id]
    except KeyError as exc:
        raise KeyError(f"unknown risk rule {rule_id!r}") from exc


def manifest():
    """Return the complete versioned rule catalogue."""
    return {
        "ruleset_id": RULESET_ID,
        "ruleset_version": RULESET_VERSION,
        "ruleset_hash": RULESET_HASH,
        "rules": [rule.as_dict() for rule in RULES],
        "changelog": [dict(entry) for entry in RULESET_CHANGELOG],
    }
