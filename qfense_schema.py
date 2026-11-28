#!/usr/bin/env python3
"""QFense event schema validation.

Schema v1 is strict and versioned. Unversioned events are accepted only for
backward compatibility with the pre-Phase-1 agent, which is still running in
the live DaemonSet until a new image is imported. Legacy events are validated
loosely and recorded with schema_version ``"0"`` in SQLite.

A producer that claims ``schema_version: "1.0"`` gets the full strict contract:
required provenance fields, exact action names, numeric ranges, and no unknown
fields. Unsupported or malformed versions are rejected instead of guessed.
"""

import json
import pathlib

import jsonschema

SCHEMA_DIR = pathlib.Path(__file__).resolve().parent / "schemas"
EVENT_SCHEMA_PATH = SCHEMA_DIR / "event-v1.schema.json"
SUPPORTED_SCHEMA_VERSIONS = ("1.0",)
LEGACY_SCHEMA_VERSION = "0"

with EVENT_SCHEMA_PATH.open("r", encoding="utf-8") as _handle:
    EVENT_V1_SCHEMA = json.load(_handle)

_EVENT_V1_VALIDATOR = jsonschema.Draft7Validator(EVENT_V1_SCHEMA)


class EventValidationError(ValueError):
    """A visible schema rejection with a machine-readable error list."""

    def __init__(self, message, errors=None, schema_version=None):
        self.errors = list(errors or [])
        self.schema_version = schema_version
        super().__init__(message)

    def as_dict(self):
        return {
            "status": "error",
            "error": str(self),
            "schema_version": self.schema_version,
            "errors": self.errors,
        }


def _format_error(error):
    path = "/".join(str(part) for part in error.absolute_path)
    if path:
        return f"/{path}: {error.message}"
    return error.message


def _check_legacy(event):
    """Validate enough of an unversioned event for safe persistence.

    Phase 0 deliberately accepted events with missing fields. That compatibility
    is preserved, but a field that is present must still have a usable type.
    """
    errors = []
    string_fields = (
        "event_id",
        "action",
        "proc",
        "algo",
        "clock_domain",
        "source",
        "node",
        "agent_instance",
        "container",
        "operation_id",
    )
    for name in string_fields:
        if name in event and event[name] is not None:
            value = event[name]
            if not isinstance(value, str) or not value or len(value) > 256:
                errors.append(f"/{name}: must be a non-empty string of at most 256 characters")

    event_id = event.get("event_id")
    if isinstance(event_id, str) and len(event_id) > 192:
        errors.append("/event_id: must be at most 192 characters")

    for name in ("pid", "event_type", "cgroup_id", "timestamp_monotonic_ns"):
        if name in event and event[name] is not None:
            value = event[name]
            if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                errors.append(f"/{name}: must be a non-negative integer")

    if "event_type" in event and event.get("event_type") is not None:
        if event["event_type"] > 3:
            errors.append("/event_type: must be between 0 and 3")

    if errors:
        raise EventValidationError(
            "legacy event validation failed", errors, LEGACY_SCHEMA_VERSION
        )


def validate_event(event):
    """Validate an event and return its effective schema version.

    Raises EventValidationError on rejection. Returns ``"1.0"`` for strict v1
    events and ``"0"`` for accepted unversioned legacy events.
    """
    if not isinstance(event, dict):
        raise EventValidationError(
            "event must be a JSON object",
            ["$: expected an object"],
            None,
        )

    if (
        "schema_version" not in event
        or event.get("schema_version") in (None, LEGACY_SCHEMA_VERSION)
    ):
        _check_legacy(event)
        return LEGACY_SCHEMA_VERSION

    version = event.get("schema_version")
    if version not in SUPPORTED_SCHEMA_VERSIONS:
        raise EventValidationError(
            "unsupported event schema_version",
            [f"/schema_version: expected one of {list(SUPPORTED_SCHEMA_VERSIONS)}"],
            str(version),
        )

    errors = sorted(
        _EVENT_V1_VALIDATOR.iter_errors(event), key=lambda error: list(error.path)
    )
    if errors:
        raise EventValidationError(
            "event v1 validation failed",
            [_format_error(error) for error in errors],
            version,
        )
    return version
