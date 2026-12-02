"""QFense Phase 5 evidence-aware cryptographic risk intelligence.

Public API:

    from risk_engine import assess_event, assess_events, ruleset_manifest

The observation pipeline is unchanged. Callers pass the same raw event dicts
and receive a versioned, explainable assessment. Raw events are never modified.
"""

from .assess import (
    EvidenceError,
    assess_event,
    assess_events,
    ruleset_manifest,
    validate_assessment,
)
from .classify import classify
from .versions import (
    ASSESSMENT_SCHEMA_VERSION,
    ASSESSMENT_VERSION,
    CLASSIFIER_VERSION,
    CONFIDENCE_METHODOLOGY_VERSION,
    ENGINE_VERSION,
    NORMALIZER_VERSION,
    RULESET_ID,
    RULESET_VERSION,
)

__all__ = [
    "ASSESSMENT_SCHEMA_VERSION",
    "ASSESSMENT_VERSION",
    "CLASSIFIER_VERSION",
    "CONFIDENCE_METHODOLOGY_VERSION",
    "ENGINE_VERSION",
    "NORMALIZER_VERSION",
    "RULESET_ID",
    "RULESET_VERSION",
    "EvidenceError",
    "assess_event",
    "assess_events",
    "classify",
    "ruleset_manifest",
    "validate_assessment",
]
