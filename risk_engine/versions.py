"""Version pins for the Phase 5 risk engine.

Every assessment names the ruleset version and hash that produced it. A rule
change is a version change: an assessment from ruleset 1.0.0 must be
reproducible from this module at that version, so historical evidence is never
silently reinterpreted by a newer rule.
"""

ENGINE_VERSION = "1.0.0"
ASSESSMENT_VERSION = "1.0.0"
ASSESSMENT_SCHEMA_VERSION = "1.0.0"
CLASSIFIER_VERSION = "1.0.0"
NORMALIZER_VERSION = "1.0.0"
CONFIDENCE_METHODOLOGY_VERSION = "1.0.0"
RULESET_ID = "qfense-crypto-risk"
RULESET_VERSION = "1.0.0"

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN")
SEVERITY_RANK = {
    "UNKNOWN": 0,
    "INFO": 1,
    "LOW": 2,
    "MEDIUM": 3,
    "HIGH": 4,
    "CRITICAL": 5,
}

CONFIDENCE_LABELS = ("high", "medium", "low", "unknown")
CONFIDENCE_RANK = {"unknown": 0, "low": 1, "medium": 2, "high": 3}

RULESET_CHANGELOG = (
    {
        "version": "1.0.0",
        "date": "2026-11-29",
        "changes": (
            "Initial evidence-aware ruleset. Replaces the action/algorithm "
            "lookup table with per-observation assessments that separate "
            "observed evidence, algorithm family, operation outcome, severity "
            "and confidence.",
            "Post-quantum observations are INFO with an explicit no-safety and "
            "no-compliance statement, not a SAFE/PQC_OBSERVED success state.",
            "Incomplete sequences, conflicts, unsupported actions and unknown "
            "algorithms produce UNKNOWN/LOW assessments instead of a guessed "
            "classification.",
        ),
    },
)


def as_manifest():
    """Return the version block embedded in every assessment."""
    return {
        "engine_version": ENGINE_VERSION,
        "assessment_version": ASSESSMENT_VERSION,
        "assessment_schema_version": ASSESSMENT_SCHEMA_VERSION,
        "normalizer_version": NORMALIZER_VERSION,
        "classifier_version": CLASSIFIER_VERSION,
        "confidence_methodology_version": CONFIDENCE_METHODOLOGY_VERSION,
        "ruleset_id": RULESET_ID,
        "ruleset_version": RULESET_VERSION,
    }
