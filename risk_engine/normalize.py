"""Evidence normalization.

Raw events stay raw. Normalization builds a separate, explicit evidence record
whose job is to state what was and was not observed. It never fills a missing
field with a plausible value:

* unknown actions become ``None`` and ``supported: false``;
* success is derived from the observed action only, never assumed;
* key parameters are ``observed: false`` unless a caller supplies verified
  evidence (the live agent does not);
* parameter-looking tokens in an algorithm name are kept as unverified name
  claims;
* unresolved library/workload identity is reported as unresolved.
"""

import hashlib
import json

from . import classify as classifier

NORMALIZER_VERSION = "1.0.0"

ACTION_CONTEXT = "Context Created"
ACTION_STARTED = "Keygen Started"
ACTION_SUCCESS = "Keygen Success"
ACTION_FAILED = "Keygen Failed"

KNOWN_ACTIONS = (ACTION_CONTEXT, ACTION_STARTED, ACTION_SUCCESS, ACTION_FAILED)

EVENT_TYPE_ACTIONS = {
    0: ACTION_CONTEXT,
    1: ACTION_STARTED,
    2: ACTION_SUCCESS,
    3: ACTION_FAILED,
}

_UNRESOLVED = (None, "", "UNRESOLVED", "UNKNOWN")


class EvidenceError(ValueError):
    """Raised when evidence cannot be normalized at all."""


def _is_resolved(value):
    return value not in _UNRESOLVED


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


def _digest(prefix, value, length=16):
    return f"{prefix}-{hashlib.sha256(_canonical(value).encode()).hexdigest()[:length]}"


def _clean_text(value):
    if isinstance(value, str):
        value = value.strip()
        return value or None
    return value


def _action_state(action):
    if action == ACTION_SUCCESS:
        return True
    if action == ACTION_FAILED:
        return False
    return None


def normalize_event(raw, index=0, parameters=None):
    """Normalize one raw event into an evidence record.

    ``parameters`` is an optional trusted parameter observation of the form
    ``{"source": "...", "verified": true, "values": {...}}``. The live agent
    has no such field, so normal pipeline evidence is always unverified.
    """
    if not isinstance(raw, dict):
        raise EvidenceError("evidence must be a JSON object")

    event_id = raw.get("event_id")
    if event_id is not None:
        event_id = str(event_id)

    action_raw = raw.get("action")
    action = action_raw if action_raw in KNOWN_ACTIONS else None
    event_type = raw.get("event_type")
    expected_action = EVENT_TYPE_ACTIONS.get(event_type)
    action_event_type_consistent = None
    if action is not None and expected_action is not None:
        action_event_type_consistent = expected_action == action

    algo = raw.get("algo")
    algorithm = classifier.classify(algo)

    ref_seed = {"event": raw, "index": index}
    evidence_ref = (
        f"event:{event_id}" if event_id else _digest("ev", ref_seed)
    )

    process_identity = _clean_text(raw.get("process_identity"))
    library_path = _clean_text(raw.get("library_path"))
    container = _clean_text(raw.get("container"))
    namespace = _clean_text(raw.get("namespace"))
    pod_name = _clean_text(raw.get("pod_name"))
    source = _clean_text(raw.get("source"))
    node = _clean_text(raw.get("node"))

    library = {
        "path": library_path,
        "id": raw.get("library_id"),
        "dev": raw.get("library_dev"),
        "ino": raw.get("library_ino"),
        "resolved": _is_resolved(library_path),
    }
    workload = {
        "process_name": _clean_text(raw.get("proc")),
        "process_identity": process_identity,
        "process_resolved": _is_resolved(process_identity),
        "container": container,
        "container_resolved": _is_resolved(container),
        "namespace": namespace,
        "pod_name": pod_name,
        "workload_resolved": _is_resolved(pod_name),
    }

    unobserved = list(algorithm["unobserved_parameters"])
    values = {}
    verified = False
    parameter_source = "not-observed"
    if isinstance(parameters, dict):
        supplied = parameters.get("values")
        if isinstance(supplied, dict):
            values = {key: supplied[key] for key in supplied}
        verified = bool(parameters.get("verified")) and bool(values)
        parameter_source = _clean_text(parameters.get("source")) or "caller"

    key_parameters = {
        "observed": bool(values),
        "verified": verified,
        "source": parameter_source,
        "values": values,
        "name_claims": dict(algorithm.get("name_claims") or {}),
        "name_claims_verified": False,
        "unobserved": [name for name in unobserved if name not in values],
    }

    return {
        "evidence_ref": evidence_ref,
        "event_id": event_id,
        "index": index,
        "schema_version": raw.get("schema_version"),
        "observed_at": raw.get("observed_at"),
        "timestamp_monotonic_ns": raw.get("timestamp_monotonic_ns"),
        "action_raw": action_raw,
        "action": action,
        "supported_action": action is not None,
        "event_type": event_type,
        "expected_action_for_event_type": expected_action,
        "action_event_type_consistent": action_event_type_consistent,
        "success": _action_state(action),
        "operation_id": _clean_text(raw.get("operation_id")),
        "algorithm_raw": algo,
        "algorithm": algorithm,
        "key_parameters": key_parameters,
        "library": library,
        "workload": workload,
        "provenance": {
            "source": source,
            "node": node,
            "agent_instance": _clean_text(raw.get("agent_instance")),
        },
    }


def _select_library(events):
    for event in events:
        if event["library"]["resolved"]:
            return dict(event["library"])
    return dict(events[0]["library"]) if events else {
        "path": None,
        "id": None,
        "dev": None,
        "ino": None,
        "resolved": False,
    }


def _select_workload(events):
    for event in events:
        if event["workload"]["process_resolved"] or event["workload"][
            "workload_resolved"
        ]:
            return dict(event["workload"])
    return dict(events[0]["workload"]) if events else {
        "process_name": None,
        "process_identity": None,
        "process_resolved": False,
        "container": None,
        "container_resolved": False,
        "namespace": None,
        "pod_name": None,
        "workload_resolved": False,
    }


def detect_conflicts(events):
    """Return explicit conflict records. Absence of a conflict is not proof."""
    conflicts = []

    has_success = any(event["action"] == ACTION_SUCCESS for event in events)
    has_failure = any(event["action"] == ACTION_FAILED for event in events)
    if has_success and has_failure:
        conflicts.append(
            {
                "kind": "outcome-conflict",
                "detail": (
                    "The same observation contains both Keygen Success and "
                    "Keygen Failed events; a single key-generation outcome "
                    "cannot be determined from the supplied evidence."
                ),
                "evidence_refs": [
                    event["evidence_ref"]
                    for event in events
                    if event["action"] in (ACTION_SUCCESS, ACTION_FAILED)
                ],
            }
        )

    for event in events:
        if event["action_event_type_consistent"] is False:
            conflicts.append(
                {
                    "kind": "action-event-type-conflict",
                    "detail": (
                        f"Event {event['evidence_ref']} reports action "
                        f"{event['action_raw']!r} but event_type "
                        f"{event['event_type']!r}, which maps to "
                        f"{event['expected_action_for_event_type']!r}."
                    ),
                    "evidence_refs": [event["evidence_ref"]],
                }
            )

    known_families = sorted(
        {
            event["algorithm"]["family"]
            for event in events
            if event["algorithm"]["family"] not in ("unknown", "MULTIPLE")
        }
    )
    if len(known_families) > 1:
        conflicts.append(
            {
                "kind": "algorithm-conflict",
                "detail": (
                    "One observation contains more than one algorithm family: "
                    + ", ".join(known_families)
                    + "."
                ),
                "evidence_refs": [
                    event["evidence_ref"]
                    for event in events
                    if event["algorithm"]["family"] in known_families
                ],
            }
        )

    operation_ids = sorted(
        {
            event["operation_id"]
            for event in events
            if event["operation_id"]
        }
    )
    if len(operation_ids) > 1:
        conflicts.append(
            {
                "kind": "operation-id-conflict",
                "detail": (
                    "The supplied events carry more than one operation_id: "
                    + ", ".join(operation_ids)
                    + "."
                ),
                "evidence_refs": [event["evidence_ref"] for event in events],
            }
        )

    return conflicts


def normalize_evidence(raw_events, parameters=None):
    """Normalize one or more raw events into a single observation record.

    Callers pass the events that belong to one cryptographic operation. The
    engine does not merge unrelated operations silently; a disagreement is
    reported as a conflict instead.
    """
    if isinstance(raw_events, dict):
        raw_events = [raw_events]
    if not isinstance(raw_events, (list, tuple)) or not raw_events:
        raise EvidenceError("evidence must be a non-empty event or list of events")

    events = [
        normalize_event(raw, index=index, parameters=parameters)
        for index, raw in enumerate(raw_events)
    ]

    actions = [event["action"] for event in events if event["action"]]
    actions_observed = []
    for action in (ACTION_CONTEXT, ACTION_STARTED, ACTION_SUCCESS, ACTION_FAILED):
        if action in actions:
            actions_observed.append(action)

    has_context = ACTION_CONTEXT in actions
    has_started = ACTION_STARTED in actions
    has_outcome = ACTION_SUCCESS in actions or ACTION_FAILED in actions

    if ACTION_SUCCESS in actions:
        primary_action = ACTION_SUCCESS
    elif ACTION_FAILED in actions:
        primary_action = ACTION_FAILED
    elif has_started:
        primary_action = ACTION_STARTED
    elif has_context:
        primary_action = ACTION_CONTEXT
    else:
        primary_action = None

    success = _action_state(primary_action)
    if ACTION_SUCCESS in actions and ACTION_FAILED in actions:
        success = None

    missing_steps = []
    if has_outcome and not has_started:
        missing_steps.append("keygen_started")
    if not has_outcome:
        missing_steps.append("keygen_outcome")
    if not has_context:
        missing_steps.append("algorithm_context")

    classifications = [event["algorithm"] for event in events]
    algorithm = classifier.merge_classifications(classifications)

    merged_name_claims = {}
    for event in events:
        for key, value in (event["key_parameters"]["name_claims"] or {}).items():
            merged_name_claims.setdefault(key, value)

    supplied_parameters = None
    for event in events:
        if event["key_parameters"]["observed"]:
            supplied_parameters = event["key_parameters"]
            break

    if supplied_parameters:
        key_parameters = dict(supplied_parameters)
        key_parameters["name_claims"] = merged_name_claims
        key_parameters["unobserved"] = [
            name
            for name in algorithm["unobserved_parameters"]
            if name not in key_parameters["values"]
        ]
    else:
        unobserved = list(algorithm["unobserved_parameters"])
        key_parameters = {
            "observed": False,
            "verified": False,
            "source": "not-observed",
            "values": {},
            "name_claims": merged_name_claims,
            "name_claims_verified": False,
            "unobserved": unobserved,
        }

    if primary_action in (ACTION_CONTEXT, ACTION_STARTED, ACTION_SUCCESS, ACTION_FAILED):
        operation_type = (
            "algorithm_context"
            if primary_action == ACTION_CONTEXT
            else "key_generation"
        )
    else:
        operation_type = "unsupported"

    primary_event = next(
        (
            item
            for item in events
            if primary_action is not None and item["action"] == primary_action
        ),
        events[0],
    )

    observation = {
        "evidence_ref": _digest(
            "obs",
            {
                "events": [event["evidence_ref"] for event in events],
                "parameters": key_parameters,
                "normalizer": NORMALIZER_VERSION,
            },
        ),
        "event_ids": [event["event_id"] for event in events if event["event_id"]],
        "evidence_refs": [event["evidence_ref"] for event in events],
        "events": events,
        "primary_event": primary_event,
        "operation_id": next(
            (event["operation_id"] for event in events if event["operation_id"]),
            None,
        ),
        "operation_type": operation_type,
        "action": primary_action,
        "actions_observed": actions_observed,
        "success": success,
        "sequence_complete": has_started and has_outcome,
        "missing_sequence_steps": missing_steps,
        "has_context": has_context,
        "has_started": has_started,
        "has_outcome": has_outcome,
        "algorithm": algorithm,
        "algorithms_observed": [
            event["algorithm"]["family"] for event in events
        ],
        "key_parameters": key_parameters,
        "library_identity": _select_library(events),
        "workload_identity": _select_workload(events),
        "schema_versions": sorted(
            {
                str(event["schema_version"])
                for event in events
                if event["schema_version"] is not None
            }
        ),
        "unsupported_actions": [
            event["action_raw"]
            for event in events
            if not event["supported_action"]
        ],
        "parameters_provided": bool(supplied_parameters),
    }

    conflicts = detect_conflicts(events)
    observation["conflicts"] = conflicts
    observation["conflict"] = bool(conflicts)
    observation["identity"] = {
        "process_resolved": observation["workload_identity"][
            "process_resolved"
        ],
        "library_resolved": observation["library_identity"]["resolved"],
        "workload_resolved": observation["workload_identity"][
            "workload_resolved"
        ],
    }
    return observation
