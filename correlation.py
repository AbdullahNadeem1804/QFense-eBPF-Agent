#!/usr/bin/env python3
"""QFense Phase 3 static/runtime cryptographic correlation.

The engine consumes two independent evidence sources:

* a CycloneDX CBOM produced by the QFense-CBOM-Scanner, and
* runtime events produced by the QFense eBPF agent (v1.0/v1.1 JSON or the
  dashboard's SQLite event table).

It deliberately does not infer component identity from an algorithm name alone.
A static finding and a runtime observation are linked only when the static
component carries an explicit, matching identity key (library path, pod UID or
container ID). Otherwise the result is UNRESOLVED rather than a guessed match.
The scanner's current CycloneDX 1.6 output contains algorithm names and source
locations but no versions or runtime identity, so a real baseline run is
expected to be dominated by UNRESOLVED findings.

STATIC_ONLY means "not observed during the supplied monitoring window". It does
not mean unused. RUNTIME_ONLY means "not found in the supplied static inventory";
it does not mean malicious.
"""

import argparse
import collections
import datetime
import hashlib
import json
import os
import pathlib
import posixpath
import re
import sqlite3
import sys
import time

import cbom
from qfense_schema import EventValidationError, validate_event

SCHEMA_VERSION = "qfense-correlation/1.0"
DRIFT_CATEGORIES = (
    "STATIC_ONLY",
    "RUNTIME_ONLY",
    "MATCHED",
    "VERSION_MISMATCH",
    "ALGORITHM_MISMATCH",
    "UNRESOLVED",
)
SUPPORTED_CYCLONEDX_VERSIONS = ("1.4", "1.5", "1.6", "1.7")
DEFAULT_ACTIONS = ("Keygen Success",)
UNRESOLVED = "UNRESOLVED"

# A static component must provide at least this much identity evidence before a
# link is allowed. Library paths and container IDs are object/workload identity;
# a pod UID alone is deliberately too weak for an automatic match.
MIN_IDENTITY_SCORE = 0.35

CANONICAL_ALGORITHMS = {
    "RSA": "RSA",
    "EC": "EC",
    "ECC": "EC",
    "DSA": "DSA",
    "ED25519": "ED25519",
    "ED448": "ED448",
    "X25519": "X25519",
    "X448": "X448",
    "ML-KEM": "ML-KEM",
    "ML-DSA": "ML-DSA",
    "SLH-DSA": "SLH-DSA",
    "SHA1": "SHA-1",
    "SHA-1": "SHA-1",
    "SHA256": "SHA-256",
    "SHA-256": "SHA-256",
    "SHA384": "SHA-384",
    "SHA-384": "SHA-384",
    "SHA512": "SHA-512",
    "SHA-512": "SHA-512",
    "SHA3-256": "SHA3-256",
    "SHA3-384": "SHA3-384",
    "SHA3-512": "SHA3-512",
}

SEVERITY = {
    "MATCHED": 1,
    "UNRESOLVED": 2,
    "VERSION_MISMATCH": 3,
    "ALGORITHM_MISMATCH": 4,
}


class CorrelationError(ValueError):
    """A visible input or correlation error."""


def _utc_now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat().replace(
        "+00:00", "Z"
    )


def _clean_text(value):
    """Return a trimmed string, or None for absent/placeholder values."""
    if value is None:
        return None
    if isinstance(value, bool):
        return str(value)
    text = str(value).strip()
    if not text:
        return None
    if text.upper() in {"UNRESOLVED", "UNKNOWN", "N/A", "NA", "NONE", "NULL"}:
        return None
    return text


def _display_text(value, default=UNRESOLVED):
    text = _clean_text(value)
    return text if text is not None else default


def _as_int(value):
    if value is None or isinstance(value, bool):
        return None
    try:
        number = int(value)
    except (TypeError, ValueError):
        return None
    return number if number >= 0 else None


def _stable_id(prefix, *parts):
    digest = hashlib.sha256(
        "\x1f".join("" if part is None else str(part) for part in parts).encode(
            "utf-8"
        )
    ).hexdigest()
    return f"{prefix}-{digest[:16]}"


def _canonical_algorithm(value):
    text = _clean_text(value)
    if text is None:
        return None
    compact = re.sub(r"[\s_]+", "-", text).strip("-").upper()
    compact = re.sub(r"-+", "-", compact)
    return CANONICAL_ALGORITHMS.get(compact, compact)


def _normalise_version(value):
    text = _clean_text(value)
    if text is None:
        return None
    if len(text) > 1 and text[0].lower() == "v" and text[1].isdigit():
        text = text[1:]
    return text


def _compare_versions(static_version, runtime_version):
    """Return equal, different, unknown, or incomparable.

    Unknown values stay unknown. A numeric prefix is never treated as a full
    version when the remaining text differs.
    """
    left = _normalise_version(static_version)
    right = _normalise_version(runtime_version)
    if left is None or right is None:
        return "unknown"
    if left.casefold() == right.casefold():
        return "equal"
    left_match = re.match(r"^(\d+(?:\.\d+)*)", left)
    right_match = re.match(r"^(\d+(?:\.\d+)*)", right)
    if left_match and right_match:
        left_tuple = tuple(int(part) for part in left_match.group(1).split("."))
        right_tuple = tuple(int(part) for part in right_match.group(1).split("."))
        if left_tuple != right_tuple:
            return "different"
    return "incomparable"


def _confidence_label(score):
    if score >= 0.8:
        return "high"
    if score >= 0.6:
        return "medium"
    if score >= 0.4:
        return "low"
    return "unresolved"


def _confidence(score):
    score = max(0.0, min(0.99, float(score)))
    return {"score": round(score, 3), "label": _confidence_label(score)}


def _property_map(properties):
    """Flatten CycloneDX property objects, supporting namespaced aliases."""
    result = {}
    for item in properties or []:
        if not isinstance(item, dict):
            continue
        name = _clean_text(item.get("name"))
        value = _clean_text(item.get("value"))
        if not name or value is None:
            continue
        key = name.casefold()
        result[key] = value
        if ":" in key:
            result.setdefault(key.split(":", 1)[1], value)
        if "." in key:
            result.setdefault(key.split(".", 1)[1], value)
    return result


def _pick(mapping, *keys):
    for key in keys:
        value = _clean_text(mapping.get(key.casefold()))
        if value is not None:
            return value
    return None


def _iter_components(items):
    for item in items or []:
        if not isinstance(item, dict):
            continue
        yield item
        yield from _iter_components(item.get("components"))


def _static_occurrences(component, properties):
    occurrences = []
    file_location = _pick(
        properties, "file_location", "file", "source_file", "location"
    )
    language = _pick(properties, "language")
    line_number = _as_int(_pick(properties, "line_number", "line"))
    if file_location or language or line_number is not None:
        occurrences.append(
            {
                "language": language,
                "file": file_location,
                "line": line_number,
                "source": "properties",
            }
        )
    evidence = component.get("evidence")
    if isinstance(evidence, dict):
        for item in evidence.get("occurrences") or []:
            if not isinstance(item, dict):
                continue
            location = _clean_text(item.get("location"))
            if location is None:
                continue
            occurrences.append(
                {
                    "language": language,
                    "file": location,
                    "line": _as_int(item.get("line")),
                    "context": _clean_text(item.get("additionalContext")),
                    "source": "evidence",
                }
            )
    if not occurrences:
        occurrences.append(
            {
                "language": language,
                "file": None,
                "line": None,
                "source": "unknown",
            }
        )
    return occurrences


def _extract_static_identity(properties):
    library_path = _pick(
        properties,
        "library_path",
        "library.path",
        "crypto.library.path",
        "qfense:library_path",
    )
    pod_uid = _pick(
        properties, "pod_uid", "k8s.pod.uid", "qfense:pod_uid"
    )
    container_id = _pick(
        properties, "container_id", "container.id", "qfense:container_id"
    )
    namespace = _pick(properties, "namespace", "k8s.namespace.name")
    pod_name = _pick(properties, "pod_name", "k8s.pod.name")
    library_name = _pick(properties, "library_name", "library")

    identity = {}
    if library_path:
        identity["library_path"] = library_path
    if pod_uid:
        identity["pod_uid"] = pod_uid
    # A 12-character container prefix is accepted by the matcher, but a shorter
    # value is not enough workload identity.
    if container_id and len(container_id) >= 12:
        identity["container_id"] = container_id
    if namespace:
        identity["namespace"] = namespace
    if pod_name:
        identity["pod_name"] = pod_name
    if library_name and not library_path:
        identity["library_name"] = library_name
    return identity


def _static_identity_status(identity):
    if any(key in identity for key in ("library_path", "pod_uid", "container_id")):
        return "RESOLVED"
    return "UNRESOLVED"


def _parse_static_component(component, index):
    comp_type = _clean_text(component.get("type"))
    crypto = component.get("cryptoProperties")
    if not isinstance(crypto, dict):
        crypto = {}
    asset_type = _clean_text(crypto.get("assetType"))
    is_crypto_asset = comp_type == "cryptographic-asset" or asset_type is not None
    if not is_crypto_asset:
        return None
    if asset_type not in (None, "algorithm"):
        return None

    properties = _property_map(component.get("properties"))
    algorithm_properties = crypto.get("algorithmProperties")
    if not isinstance(algorithm_properties, dict):
        algorithm_properties = {}
    name = _display_text(component.get("name"))
    algorithm_raw = (
        _clean_text(algorithm_properties.get("algorithmFamily")) or name
    )
    version = (
        _normalise_version(component.get("version"))
        or _normalise_version(_pick(properties, "version", "library_version"))
    )
    identity = _extract_static_identity(properties)
    bom_ref = _clean_text(component.get("bom-ref")) or f"static-{index}"

    return {
        "component_id": _stable_id("static", bom_ref, name, algorithm_raw, version),
        "source_ref": bom_ref,
        "bom_refs": [bom_ref],
        "name": name,
        "algorithm": _canonical_algorithm(algorithm_raw),
        "algorithm_raw": _clean_text(algorithm_raw),
        "version": version,
        "identity": identity,
        "identity_status": _static_identity_status(identity),
        "occurrences": _static_occurrences(component, properties),
        "properties": properties,
        "purl": _clean_text(component.get("purl")),
        "cyclonedx_type": comp_type,
        "crypto_asset_type": asset_type,
    }


def load_static_cbom(path):
    try:
        with open(path, "r", encoding="utf-8") as handle:
            document = json.load(handle)
    except OSError as exc:
        raise CorrelationError(f"cannot read static CBOM {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise CorrelationError(f"static CBOM {path} is not valid JSON: {exc}") from exc
    return parse_static_cbom(document)


def parse_static_cbom(document):
    if not isinstance(document, dict):
        raise CorrelationError("static CBOM must be a JSON object")
    if document.get("bomFormat") != "CycloneDX":
        raise CorrelationError("static CBOM bomFormat must be CycloneDX")
    spec_version = _clean_text(document.get("specVersion"))
    if spec_version not in SUPPORTED_CYCLONEDX_VERSIONS:
        raise CorrelationError(
            "unsupported CycloneDX specVersion "
            f"{spec_version!r}; expected one of {list(SUPPORTED_CYCLONEDX_VERSIONS)}"
        )

    components = []
    skipped = 0
    for index, raw in enumerate(_iter_components(document.get("components"))):
        parsed = _parse_static_component(raw, index)
        if parsed is None:
            skipped += 1
            continue
        components.append(parsed)
    return components, {
        "spec_version": spec_version,
        "components_total": len(components) + skipped,
        "components_used": len(components),
        "components_skipped": skipped,
        "serial_number": _clean_text(document.get("serialNumber")),
    }


def _is_sqlite(path):
    try:
        with open(path, "rb") as handle:
            return handle.read(16) == b"SQLite format 3\x00"
    except OSError:
        return False


def _load_sqlite_records(path, actions):
    try:
        connection = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    except sqlite3.Error as exc:
        raise CorrelationError(f"cannot open runtime database {path}: {exc}") from exc
    connection.row_factory = sqlite3.Row
    try:
        columns = {
            row[1] for row in connection.execute("PRAGMA table_info(events)")
        }
        if not columns:
            raise CorrelationError(f"runtime database {path} has no events table")
        query = "SELECT * FROM events"
        parameters = ()
        if actions:
            placeholders = ", ".join("?" for _ in actions)
            query += f" WHERE action IN ({placeholders})"
            parameters = tuple(actions)
        query += " ORDER BY id"
        rows = connection.execute(query, parameters).fetchall()
    except sqlite3.Error as exc:
        raise CorrelationError(f"cannot read runtime database {path}: {exc}") from exc
    finally:
        connection.close()
    records = []
    for row in rows:
        record = {key: row[key] for key in row.keys()}
        record["_origin"] = "sqlite"
        records.append(record)
    return records


def _load_json_records(path):
    try:
        text = pathlib.Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise CorrelationError(f"cannot read runtime input {path}: {exc}") from exc
    try:
        document = json.loads(text)
    except json.JSONDecodeError:
        document = None
    if document is not None:
        if isinstance(document, list):
            return document
        if isinstance(document, dict) and isinstance(document.get("events"), list):
            return document["events"]
        if isinstance(document, dict):
            return [document]
        raise CorrelationError("runtime JSON must be an object or array")

    records = []
    for line_number, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            raise CorrelationError(
                f"runtime JSONL line {line_number} is invalid: {exc}"
            ) from exc
        if isinstance(record, dict):
            records.append(record)
    return records


def _first_value(record, *keys):
    for key in keys:
        if key in record and record.get(key) is not None:
            return record.get(key)
    return None


def _normalise_runtime_record(record, origin, index):
    if not isinstance(record, dict):
        raise CorrelationError(f"runtime record {index} must be a JSON object")

    if "schema_version" in record:
        try:
            validate_event(record)
        except EventValidationError as exc:
            raise CorrelationError(
                f"runtime record {index} rejected by the event schema: {exc}"
            ) from exc
        is_normalized = False
    else:
        is_normalized = (
            record.get("kind") == "runtime_observation"
            or "observation_ref" in record
            or ("algorithm" in record and "algo" not in record)
        )
        if not is_normalized and "algo" in record:
            try:
                validate_event(record)
            except EventValidationError as exc:
                raise CorrelationError(
                    f"runtime record {index} rejected as a legacy event: {exc}"
                ) from exc

    algorithm_raw = _clean_text(
        _first_value(record, "algo", "algorithm", "name")
    )
    if origin == "sqlite":
        # The dashboard's container_id column is the short display identity.
        # Only container_full_id, or a literal 64-hex value, is a full ID.
        container_short = _clean_text(record.get("container_id"))
        container_full = _clean_text(record.get("container_full_id"))
        if not container_full and container_short and re.fullmatch(
            r"[a-f0-9]{64}", container_short
        ):
            container_full = container_short
    else:
        container_full = _clean_text(
            _first_value(record, "container_full_id", "container_id")
        )
        container_short = _clean_text(record.get("container"))

    event_ids = []
    raw_event_ids = record.get("event_ids")
    if isinstance(raw_event_ids, list):
        event_ids = [
            _clean_text(value) for value in raw_event_ids if _clean_text(value)
        ]
    event_id = _clean_text(record.get("event_id"))
    if event_id and event_id not in event_ids:
        event_ids.insert(0, event_id)

    actions = []
    raw_actions = record.get("actions")
    if isinstance(raw_actions, list):
        actions = [
            _clean_text(value) for value in raw_actions if _clean_text(value)
        ]
    action = _clean_text(record.get("action"))
    if action and action not in actions:
        actions.append(action)

    timestamp = _as_int(
        _first_value(
            record,
            "timestamp_monotonic_ns",
            "timestamp_ns",
            "first_timestamp_ns",
        )
    )
    operation_count = _as_int(record.get("operation_count"))

    return {
        "origin": origin,
        "is_normalized": is_normalized,
        "observation_ref": _clean_text(record.get("observation_ref")),
        "algorithm": _canonical_algorithm(algorithm_raw),
        "algorithm_raw": algorithm_raw,
        "library_path": _clean_text(record.get("library_path")),
        "library_version": _normalise_version(record.get("library_version")),
        "library_dev": _as_int(record.get("library_dev")),
        "library_ino": _as_int(record.get("library_ino")),
        "container_id": container_full,
        "container": container_short,
        "pod_uid": _clean_text(record.get("pod_uid")),
        "namespace": _clean_text(record.get("namespace")),
        "pod_name": _clean_text(record.get("pod_name")),
        "node": _clean_text(record.get("node")),
        "process_identity": _clean_text(record.get("process_identity")),
        "pid": _as_int(_first_value(record, "pid", "tgid")),
        "tgid": _as_int(record.get("tgid")),
        "process_start_time_ns": _as_int(record.get("process_start_time_ns")),
        "timestamp_ns": timestamp,
        "event_ids": event_ids,
        "actions": actions,
        "operation_count": operation_count,
        "source": _clean_text(record.get("source")),
        "agent_instance": _clean_text(record.get("agent_instance")),
    }


def _load_runtime_records(runtime_path=None, runtime_records=None, actions=None):
    if runtime_records is not None:
        return [
            _normalise_runtime_record(record, "inline", index)
            for index, record in enumerate(runtime_records)
        ], "<inline>"
    if not runtime_path:
        raise CorrelationError("a runtime path or runtime records are required")
    if _is_sqlite(runtime_path):
        raw = _load_sqlite_records(runtime_path, actions)
        return [
            _normalise_runtime_record(record, "sqlite", index)
            for index, record in enumerate(raw)
        ], str(runtime_path)
    raw = _load_json_records(runtime_path)
    return [
        _normalise_runtime_record(record, "json", index)
        for index, record in enumerate(raw)
    ], str(runtime_path)


def _action_allowed(record, actions):
    if record.get("is_normalized"):
        return True
    if not actions:
        return True
    action = record.get("actions")
    if not action:
        return True
    return any(value in actions for value in action)


def _observation_key(record):
    reference = record.get("observation_ref")
    if reference:
        return ("ref", reference)
    process = record.get("process_identity")
    if not process:
        pid = record.get("tgid") or record.get("pid")
        start = record.get("process_start_time_ns")
        if pid is not None:
            process = f"{pid}:{start if start is not None else 'UNRESOLVED'}"
    return (
        "event",
        record.get("pod_uid"),
        record.get("container_id") or record.get("container"),
        process,
        record.get("library_path"),
        record.get("library_dev"),
        record.get("library_ino"),
        record.get("algorithm"),
    )


def _single(values):
    unique = {value for value in values if value is not None}
    if len(unique) == 1:
        return next(iter(unique)), False
    if len(unique) > 1:
        return None, True
    return None, False


def _merge_runtime_group(records):
    first = records[0]
    observation_ref = _clean_text(first.get("observation_ref"))
    if observation_ref:
        observation_id = _stable_id("obs", observation_ref)
    else:
        observation_id = _stable_id("obs", *(_observation_key(first)))
        observation_ref = f"obs-{observation_id.split('-', 1)[1][:12]}"

    algorithm, algorithm_conflict = _single(
        [record.get("algorithm") for record in records]
    )
    library_path, path_conflict = _single(
        [record.get("library_path") for record in records]
    )
    library_version, version_conflict = _single(
        [record.get("library_version") for record in records]
    )
    library_dev, dev_conflict = _single(
        [record.get("library_dev") for record in records]
    )
    library_ino, ino_conflict = _single(
        [record.get("library_ino") for record in records]
    )
    container_id, container_conflict = _single(
        [record.get("container_id") for record in records]
    )
    pod_uid, pod_conflict = _single(
        [record.get("pod_uid") for record in records]
    )
    namespace, namespace_conflict = _single(
        [record.get("namespace") for record in records]
    )
    pod_name, pod_name_conflict = _single(
        [record.get("pod_name") for record in records]
    )
    process_identity, process_conflict = _single(
        [record.get("process_identity") for record in records]
    )

    timestamps = [
        record["timestamp_ns"]
        for record in records
        if record.get("timestamp_ns") is not None
    ]
    event_ids = []
    actions = []
    for record in records:
        for event_id in record.get("event_ids") or []:
            if event_id not in event_ids:
                event_ids.append(event_id)
        for action in record.get("actions") or []:
            if action not in actions:
                actions.append(action)

    operation_count = sum(
        record.get("operation_count") or 1 for record in records
    )
    identity_conflict = any(
        (
            path_conflict,
            dev_conflict,
            ino_conflict,
            container_conflict,
            pod_conflict,
            namespace_conflict,
            pod_name_conflict,
            process_conflict,
        )
    )
    identity_status = (
        "RESOLVED"
        if (library_path or pod_uid or container_id) and not identity_conflict
        else "UNRESOLVED"
    )

    return {
        "observation_id": observation_id,
        "observation_ref": observation_ref,
        "algorithm": algorithm,
        "algorithm_raw": _display_text(first.get("algorithm_raw")),
        "library_path": library_path,
        "library_version": library_version,
        "library_dev": library_dev,
        "library_ino": library_ino,
        "container_id": container_id,
        "container": _display_text(first.get("container")),
        "pod_uid": pod_uid,
        "namespace": namespace,
        "pod_name": pod_name,
        "node": _display_text(first.get("node")),
        "process_identity": process_identity,
        "pid": first.get("pid"),
        "tgid": first.get("tgid"),
        "process_start_time_ns": first.get("process_start_time_ns"),
        "actions": sorted(actions),
        "event_ids": event_ids,
        "operation_count": operation_count,
        "first_timestamp_ns": min(timestamps) if timestamps else None,
        "last_timestamp_ns": max(timestamps) if timestamps else None,
        "source": _display_text(first.get("source")),
        "agent_instance": _display_text(first.get("agent_instance")),
        "identity_status": identity_status,
        "identity_conflict": identity_conflict,
        "library_version_conflict": version_conflict,
        "algorithm_conflict": algorithm_conflict,
        "record_count": len(records),
    }


def _build_runtime_observations(records, actions, window_start_ns, window_end_ns):
    timestamps = [
        record["timestamp_ns"]
        for record in records
        if record.get("timestamp_ns") is not None
    ]
    observed_start = min(timestamps) if timestamps else None
    observed_end = max(timestamps) if timestamps else None

    explicit = window_start_ns is not None or window_end_ns is not None
    start = window_start_ns if window_start_ns is not None else observed_start
    end = window_end_ns if window_end_ns is not None else observed_end
    if explicit and start is not None and end is not None and start > end:
        raise CorrelationError("window start must not be greater than window end")
    if explicit and (window_start_ns is not None or window_end_ns is not None):
        window_source = "explicit"
    elif start is not None and end is not None:
        window_source = "observed_events"
    else:
        window_source = "undefined"

    selected = []
    excluded = collections.Counter()
    for record in records:
        if not _action_allowed(record, actions):
            excluded["action"] += 1
            continue
        timestamp = record.get("timestamp_ns")
        if explicit:
            if timestamp is None:
                excluded["missing_timestamp"] += 1
                continue
            if window_start_ns is not None and timestamp < window_start_ns:
                excluded["before_window"] += 1
                continue
            if window_end_ns is not None and timestamp > window_end_ns:
                excluded["after_window"] += 1
                continue
        selected.append(record)

    groups = collections.OrderedDict()
    for record in selected:
        groups.setdefault(_observation_key(record), []).append(record)
    observations = [
        _merge_runtime_group(group) for group in groups.values()
    ]
    observations.sort(key=lambda item: item["observation_ref"])

    return observations, {
        "start_ns": start,
        "end_ns": end,
        "source": window_source,
        "records_total": len(records),
        "records_selected": len(selected),
        "records_excluded": dict(excluded),
        "observed_start_ns": observed_start,
        "observed_end_ns": observed_end,
    }


def _identity_match(static, observation):
    """Return identity evidence, or None when the static identity does not fit."""
    identity = static.get("identity") or {}
    evidence = []
    if "library_path" in identity:
        runtime_path = observation.get("library_path")
        if not runtime_path:
            return None
        if posixpath.normpath(identity["library_path"]) != posixpath.normpath(
            runtime_path
        ):
            return None
        evidence.append(
            {
                "type": "library_path",
                "static": identity["library_path"],
                "runtime": runtime_path,
                "match": "exact",
                "weight": 0.5,
            }
        )
    if "pod_uid" in identity:
        runtime_pod = observation.get("pod_uid")
        if not runtime_pod or identity["pod_uid"] != runtime_pod:
            return None
        evidence.append(
            {
                "type": "pod_uid",
                "static": identity["pod_uid"],
                "runtime": runtime_pod,
                "match": "exact",
                "weight": 0.3,
            }
        )
    if "container_id" in identity:
        runtime_container = observation.get("container_id")
        static_container = identity["container_id"]
        if not runtime_container:
            return None
        if static_container == runtime_container:
            match = "exact"
            weight = 0.35
        elif len(static_container) >= 12 and runtime_container.startswith(
            static_container
        ):
            match = "prefix"
            weight = 0.25
        elif len(runtime_container) >= 12 and static_container.startswith(
            runtime_container
        ):
            match = "prefix"
            weight = 0.25
        else:
            return None
        evidence.append(
            {
                "type": "container_id",
                "static": static_container,
                "runtime": runtime_container,
                "match": match,
                "weight": weight,
            }
        )
    if "namespace" in identity:
        runtime_namespace = observation.get("namespace")
        if not runtime_namespace or identity["namespace"] != runtime_namespace:
            return None
        evidence.append(
            {
                "type": "namespace",
                "static": identity["namespace"],
                "runtime": runtime_namespace,
                "match": "exact",
                "weight": 0.05,
            }
        )
    if "pod_name" in identity:
        runtime_pod_name = observation.get("pod_name")
        if not runtime_pod_name or identity["pod_name"] != runtime_pod_name:
            return None
        evidence.append(
            {
                "type": "pod_name",
                "static": identity["pod_name"],
                "runtime": runtime_pod_name,
                "match": "exact",
                "weight": 0.05,
            }
        )
    if not evidence:
        return None
    return evidence


def _identity_score(evidence):
    return sum(item["weight"] for item in evidence)


def _specificity(evidence):
    return (_identity_score(evidence), len(evidence))


def _pair_result(static, observation, evidence, unique_candidate):
    algorithm_static = static.get("algorithm")
    algorithm_runtime = observation.get("algorithm")
    version_result = _compare_versions(
        static.get("version"), observation.get("library_version")
    )
    identity_score = _identity_score(evidence)

    if not algorithm_static or not algorithm_runtime:
        drift = "UNRESOLVED"
        reason = "algorithm identity is unresolved on one side"
    elif algorithm_static != algorithm_runtime:
        drift = "ALGORITHM_MISMATCH"
        reason = (
            f"component identity matched but static algorithm "
            f"{algorithm_static} differs from runtime algorithm "
            f"{algorithm_runtime}"
        )
    elif version_result == "different":
        drift = "VERSION_MISMATCH"
        reason = (
            f"component identity and algorithm matched but static version "
            f"{static.get('version')} differs from runtime version "
            f"{observation.get('library_version')}"
        )
    elif version_result == "incomparable":
        drift = "UNRESOLVED"
        reason = "versions are present but cannot be compared safely"
    else:
        drift = "MATCHED"
        if version_result == "unknown":
            reason = (
                "component identity and algorithm matched; at least one "
                "version is unknown and was not invented"
            )
        else:
            reason = "component identity, algorithm and version matched"

    score = identity_score
    if algorithm_static and algorithm_runtime and algorithm_static == algorithm_runtime:
        score += 0.15
    if version_result == "equal":
        score += 0.05
    if unique_candidate:
        score += 0.05
    if drift == "UNRESOLVED" and version_result == "incomparable":
        score -= 0.05

    pair_evidence = list(evidence)
    pair_evidence.append(
        {
            "type": "algorithm",
            "static": algorithm_static,
            "runtime": algorithm_runtime,
            "match": "exact"
            if algorithm_static and algorithm_static == algorithm_runtime
            else "mismatch"
            if algorithm_static and algorithm_runtime
            else "unknown",
        }
    )
    pair_evidence.append(
        {
            "type": "version",
            "static": static.get("version"),
            "runtime": observation.get("library_version"),
            "result": version_result,
        }
    )
    return {
        "drift": drift,
        "reason": reason,
        "confidence": _confidence(score),
        "evidence": pair_evidence,
        "version_result": version_result,
    }


def _strongest(links):
    if not links:
        return None
    return max(links, key=lambda link: (SEVERITY[link["drift"]], link["confidence"]["score"]))


def _build_findings(statics, observations, window_defined):
    runtime_candidates = {}
    runtime_ambiguous = {}
    runtime_candidate_refs = collections.defaultdict(list)

    for observation in observations:
        candidates = []
        for static in statics:
            if static["identity_status"] != "RESOLVED":
                continue
            evidence = _identity_match(static, observation)
            if evidence:
                candidates.append((static, evidence))
                runtime_candidate_refs[static["component_id"]].append(
                    observation["observation_ref"]
                )
        runtime_candidates[observation["observation_id"]] = candidates
        if candidates:
            best = max(_specificity(evidence) for _, evidence in candidates)
            top = [
                (static, evidence)
                for static, evidence in candidates
                if _specificity(evidence) == best
            ]
        else:
            top = []
        runtime_ambiguous[observation["observation_id"]] = (
            [static["component_id"] for static, _ in top] if len(top) > 1 else []
        )

    links_by_static = collections.defaultdict(list)
    links_by_runtime = collections.defaultdict(list)
    ambiguous_static_ids = set()
    for observation in observations:
        candidates = runtime_candidates[observation["observation_id"]]
        if not candidates:
            continue
        best = max(_specificity(evidence) for _, evidence in candidates)
        top = [
            (static, evidence)
            for static, evidence in candidates
            if _specificity(evidence) == best
        ]
        if len(top) > 1:
            for static, _ in top:
                ambiguous_static_ids.add(static["component_id"])
            continue
        static, evidence = top[0]
        if _identity_score(evidence) < MIN_IDENTITY_SCORE:
            continue
        result = _pair_result(
            static, observation, evidence, unique_candidate=len(candidates) == 1
        )
        link = {
            "runtime_ref": observation["observation_ref"],
            "runtime_id": observation["observation_id"],
            "drift": result["drift"],
            "reason": result["reason"],
            "confidence": result["confidence"],
            "evidence": result["evidence"],
        }
        links_by_static[static["component_id"]].append(link)
        links_by_runtime[observation["observation_id"]].append(
            {"static_id": static["component_id"], **link}
        )

    static_findings = []
    for static in statics:
        links = links_by_static.get(static["component_id"], [])
        if links:
            strongest = _strongest(links)
            drift = strongest["drift"]
            reason = strongest["reason"]
            confidence = strongest["confidence"]
        elif not static.get("algorithm"):
            drift = "UNRESOLVED"
            reason = "static algorithm is missing"
            confidence = _confidence(0.0)
        elif static["identity_status"] != "RESOLVED":
            drift = "UNRESOLVED"
            reason = (
                "static component has no library, pod UID or container identity "
                "that can be linked to a runtime workload"
            )
            confidence = _confidence(0.0)
        elif static["component_id"] in ambiguous_static_ids:
            drift = "UNRESOLVED"
            reason = (
                "multiple static components have equally specific identity for "
                "the same runtime observation"
            )
            confidence = _confidence(0.0)
        elif runtime_candidate_refs.get(static["component_id"]):
            drift = "UNRESOLVED"
            reason = (
                "runtime candidates exist but no candidate has enough identity "
                "evidence for a match"
            )
            confidence = _confidence(0.0)
        elif not window_defined:
            drift = "UNRESOLVED"
            reason = (
                "no defined monitoring window; absence of a runtime observation "
                "cannot be classified as STATIC_ONLY"
            )
            confidence = _confidence(0.0)
        else:
            drift = "STATIC_ONLY"
            reason = (
                "not observed during the supplied monitoring window; this does "
                "not mean the component is unused"
            )
            confidence = _confidence(0.5)

        finding = {
            "finding_id": _stable_id("finding", "static", static["component_id"]),
            "drift": drift,
            "static_component_id": static["component_id"],
            "static_ref": static["source_ref"],
            "static_refs": list(static["bom_refs"]),
            "runtime_refs": sorted(link["runtime_ref"] for link in links),
            "reason": reason,
            "confidence": confidence,
            "links": links,
            "evidence": [
                {
                    "type": "monitoring_window",
                    "start_ns": None,
                    "end_ns": None,
                    "defined": window_defined,
                }
            ],
        }
        static_findings.append(finding)

    runtime_findings = []
    for observation in observations:
        links = links_by_runtime.get(observation["observation_id"], [])
        if links:
            strongest = max(
                links,
                key=lambda link: (
                    SEVERITY[link["drift"]],
                    link["confidence"]["score"],
                ),
            )
            continue
        ambiguous = bool(runtime_ambiguous.get(observation["observation_id"]))
        candidates = runtime_candidates.get(observation["observation_id"], [])
        same_algorithm = [
            static
            for static in statics
            if static.get("algorithm")
            and static.get("algorithm") == observation.get("algorithm")
        ]
        if not observation.get("algorithm"):
            drift = "UNRESOLVED"
            reason = "runtime algorithm is missing"
            confidence = _confidence(0.0)
        elif ambiguous:
            drift = "UNRESOLVED"
            reason = (
                "multiple static components have equally specific identity for "
                "this runtime observation"
            )
            confidence = _confidence(0.0)
        elif candidates:
            drift = "UNRESOLVED"
            reason = (
                "a static candidate exists but its identity evidence is below "
                "the automatic-match threshold"
            )
            confidence = _confidence(0.0)
        elif same_algorithm:
            drift = "UNRESOLVED"
            reason = (
                "the algorithm appears in the static inventory but no static "
                "component has identity evidence for this workload"
            )
            confidence = _confidence(0.0)
        elif observation["identity_status"] != "RESOLVED":
            drift = "UNRESOLVED"
            reason = "runtime observation has no usable workload or library identity"
            confidence = _confidence(0.0)
        else:
            drift = "RUNTIME_ONLY"
            reason = (
                "observed at runtime but not found in the supplied static "
                "inventory; this does not mean the observation is malicious"
            )
            confidence = _confidence(0.6)
        finding = {
            "finding_id": _stable_id(
                "finding", "runtime", observation["observation_id"]
            ),
            "drift": drift,
            "static_component_id": None,
            "static_ref": None,
            "static_refs": [],
            "runtime_refs": [observation["observation_ref"]],
            "reason": reason,
            "confidence": confidence,
            "links": [],
            "evidence": [
                {
                    "type": "monitoring_window",
                    "start_ns": None,
                    "end_ns": None,
                    "defined": window_defined,
                }
            ],
        }
        runtime_findings.append(finding)

    return static_findings, runtime_findings, links_by_static, links_by_runtime


def _build_result(
    statics,
    observations,
    static_meta,
    runtime_meta,
    static_input,
    runtime_input,
    actions,
    window,
    ground_truth,
    processing_time_ms,
):
    window_defined = window["start_ns"] is not None and window["end_ns"] is not None
    static_findings, runtime_findings, links_by_static, links_by_runtime = _build_findings(
        statics, observations, window_defined
    )

    findings = static_findings + runtime_findings

    for static in statics:
        links = links_by_static.get(static["component_id"], [])
        strongest = _strongest(links)
        static["drift"] = strongest["drift"] if strongest else next(
            finding["drift"]
            for finding in static_findings
            if finding["static_component_id"] == static["component_id"]
        )
        static["finding_id"] = next(
            finding["finding_id"]
            for finding in static_findings
            if finding["static_component_id"] == static["component_id"]
        )
        static["correlation_refs"] = sorted(
            link["runtime_ref"] for link in links
        )

    for observation in observations:
        links = links_by_runtime.get(observation["observation_id"], [])
        if links:
            strongest = max(
                links,
                key=lambda link: (
                    SEVERITY[link["drift"]],
                    link["confidence"]["score"],
                ),
            )
            observation["drift"] = strongest["drift"]
            finding_ids = set()
            for link in links:
                for finding in static_findings:
                    if finding["static_component_id"] == link["static_id"]:
                        finding_ids.add(finding["finding_id"])
            observation["finding_ids"] = sorted(finding_ids)
        else:
            observation["drift"] = next(
                finding["drift"]
                for finding in runtime_findings
                if observation["observation_ref"] in finding["runtime_refs"]
            )
            observation["finding_ids"] = sorted(
                finding["finding_id"]
                for finding in runtime_findings
                if observation["observation_ref"] in finding["runtime_refs"]
            )
        observation["correlation_refs"] = sorted(
            link["static_id"] for link in links
        )

    for finding in findings:
        for evidence in finding["evidence"]:
            if evidence["type"] == "monitoring_window":
                evidence["start_ns"] = window["start_ns"]
                evidence["end_ns"] = window["end_ns"]

    drift_counts = collections.Counter(finding["drift"] for finding in findings)
    static_counts = collections.Counter(item["drift"] for item in statics)
    runtime_counts = collections.Counter(
        item["drift"] for item in observations
    )

    matched_static = {
        finding["static_component_id"]
        for finding in static_findings
        if finding["drift"] in {
            "MATCHED",
            "VERSION_MISMATCH",
            "ALGORITHM_MISMATCH",
            "UNRESOLVED",
        }
        and finding["runtime_refs"]
    }
    matched_runtime = {
        observation["observation_id"]
        for observation in observations
        if observation.get("correlation_refs")
    }

    total_findings = len(findings)
    unresolved_findings = drift_counts.get("UNRESOLVED", 0)
    metrics = {
        "processing_time_ms": round(processing_time_ms, 3),
        "matching_precision": None,
        "matching_recall": None,
        "false_matches": None,
        "unresolved_rate": (
            round(unresolved_findings / total_findings, 4)
            if total_findings
            else None
        ),
        "inventory_coverage": {
            "static_components": len(statics),
            "static_with_runtime_link": len(matched_static),
            "static_matched_fraction": (
                round(len(matched_static) / len(statics), 4) if statics else None
            ),
            "runtime_observations": len(observations),
            "runtime_with_static_link": len(matched_runtime),
            "runtime_matched_fraction": (
                round(len(matched_runtime) / len(observations), 4)
                if observations
                else None
            ),
            "static_identity_resolved_fraction": (
                round(
                    sum(
                        1
                        for item in statics
                        if item["identity_status"] == "RESOLVED"
                    )
                    / len(statics),
                    4,
                )
                if statics
                else None
            ),
            "runtime_identity_resolved_fraction": (
                round(
                    sum(
                        1
                        for item in observations
                        if item["identity_status"] == "RESOLVED"
                    )
                    / len(observations),
                    4,
                )
                if observations
                else None
            ),
        },
    }

    ground_truth_result = None
    if ground_truth is not None:
        ground_truth_result = _evaluate_ground_truth(
            ground_truth, statics, observations, findings
        )
        metrics["matching_precision"] = ground_truth_result["precision"]
        metrics["matching_recall"] = ground_truth_result["recall"]
        metrics["false_matches"] = ground_truth_result["false_positives"]

    result = {
        "schema_version": SCHEMA_VERSION,
        "generated_at": _utc_now(),
        "monitoring_window": window,
        "inputs": {
            "static": static_input,
            "runtime": runtime_input,
            "static_spec_version": static_meta.get("spec_version"),
            "static_components_total": static_meta.get("components_total"),
            "static_components_used": static_meta.get("components_used"),
            "static_components_skipped": static_meta.get("components_skipped"),
            "runtime_records_total": window.get("records_total"),
            "runtime_records_selected": window.get("records_selected"),
            "actions": list(actions or []),
        },
        "summary": {
            "static_components": len(statics),
            "runtime_observations": len(observations),
            "findings": len(findings),
            "drift": {key: drift_counts.get(key, 0) for key in DRIFT_CATEGORIES},
            "static_components_by_drift": {
                key: static_counts.get(key, 0) for key in DRIFT_CATEGORIES
            },
            "runtime_observations_by_drift": {
                key: runtime_counts.get(key, 0) for key in DRIFT_CATEGORIES
            },
        },
        "metrics": metrics,
        "static_components": statics,
        "runtime_observations": observations,
        "findings": findings,
    }
    if ground_truth_result is not None:
        result["ground_truth"] = ground_truth_result
    return result


def _resolve_static_ref(reference, statics):
    for static in statics:
        if reference in {
            static["component_id"],
            static["source_ref"],
            *static["bom_refs"],
        }:
            return static
    return None


def _evaluate_ground_truth(ground_truth, statics, observations, findings):
    if isinstance(ground_truth, (str, os.PathLike)):
        try:
            with open(ground_truth, "r", encoding="utf-8") as handle:
                ground_truth = json.load(handle)
        except OSError as exc:
            raise CorrelationError(
                f"cannot read ground truth {ground_truth}: {exc}"
            ) from exc
        except json.JSONDecodeError as exc:
            raise CorrelationError(
                f"ground truth {ground_truth} is not valid JSON: {exc}"
            ) from exc
    if not isinstance(ground_truth, dict):
        raise CorrelationError("ground truth must be a JSON object")

    static_by_ref = {}
    for static in statics:
        static_by_ref[static["component_id"]] = static
        static_by_ref[static["source_ref"]] = static
        for ref in static["bom_refs"]:
            static_by_ref[ref] = static
    observation_by_ref = {
        observation["observation_ref"]: observation
        for observation in observations
    }
    observation_by_ref.update(
        {
            observation["observation_id"]: observation
            for observation in observations
        }
    )

    errors = []
    expected_pairs = set()
    for pair in ground_truth.get("pairs") or []:
        if not isinstance(pair, dict):
            errors.append("ground truth pair is not an object")
            continue
        static_ref = pair.get("static_ref")
        runtime_ref = pair.get("runtime_ref")
        static = static_by_ref.get(static_ref)
        observation = observation_by_ref.get(runtime_ref)
        if static is None:
            errors.append(f"unknown ground truth static_ref {static_ref!r}")
            continue
        if observation is None:
            errors.append(f"unknown ground truth runtime_ref {runtime_ref!r}")
            continue
        expected_pairs.add((static["component_id"], observation["observation_ref"]))

    predicted_pairs = set()
    for finding in findings:
        static_id = finding.get("static_component_id")
        if not static_id:
            continue
        for runtime_ref in finding.get("runtime_refs") or []:
            predicted_pairs.add((static_id, runtime_ref))

    true_positives = len(expected_pairs & predicted_pairs)
    false_positives = len(predicted_pairs - expected_pairs)
    false_negatives = len(expected_pairs - predicted_pairs)
    precision = (
        round(true_positives / len(predicted_pairs), 4)
        if predicted_pairs
        else None
    )
    recall = (
        round(true_positives / len(expected_pairs), 4)
        if expected_pairs
        else None
    )

    static_drift = {}
    runtime_drift = {}
    for reference, expected in (ground_truth.get("static_drift") or {}).items():
        static = static_by_ref.get(reference)
        if static is None:
            errors.append(f"unknown static_drift ref {reference!r}")
            continue
        static_drift[static["component_id"]] = expected
    for reference, expected in (ground_truth.get("runtime_drift") or {}).items():
        observation = observation_by_ref.get(reference)
        if observation is None:
            errors.append(f"unknown runtime_drift ref {reference!r}")
            continue
        runtime_drift[observation["observation_ref"]] = expected

    static_confusion = collections.Counter()
    for static_id, expected in static_drift.items():
        static = next(
            item for item in statics if item["component_id"] == static_id
        )
        static_confusion[(expected, static["drift"])] += 1
    runtime_confusion = collections.Counter()
    for observation_ref, expected in runtime_drift.items():
        observation = observation_by_ref[observation_ref]
        runtime_confusion[(expected, observation["drift"])] += 1

    static_correct = sum(
        count
        for (expected, actual), count in static_confusion.items()
        if expected == actual
    )
    runtime_correct = sum(
        count
        for (expected, actual), count in runtime_confusion.items()
        if expected == actual
    )

    return {
        "pairs_expected": len(expected_pairs),
        "pairs_predicted": len(predicted_pairs),
        "true_positives": true_positives,
        "false_positives": false_positives,
        "false_negatives": false_negatives,
        "precision": precision,
        "recall": recall,
        "static_drift_checked": len(static_drift),
        "static_drift_correct": static_correct,
        "static_drift_accuracy": (
            round(static_correct / len(static_drift), 4) if static_drift else None
        ),
        "runtime_drift_checked": len(runtime_drift),
        "runtime_drift_correct": runtime_correct,
        "runtime_drift_accuracy": (
            round(runtime_correct / len(runtime_drift), 4)
            if runtime_drift
            else None
        ),
        "static_confusion": {
            f"{expected}->{actual}": count
            for (expected, actual), count in sorted(static_confusion.items())
        },
        "runtime_confusion": {
            f"{expected}->{actual}": count
            for (expected, actual), count in sorted(runtime_confusion.items())
        },
        "errors": errors,
    }


def correlate(
    static_document=None,
    static_path=None,
    runtime_records=None,
    runtime_path=None,
    actions=DEFAULT_ACTIONS,
    window_start_ns=None,
    window_end_ns=None,
    ground_truth=None,
):
    """Parse both evidence sources, correlate them, and return a result dict."""
    started = time.perf_counter()
    if static_document is not None:
        statics, static_meta = parse_static_cbom(static_document)
        static_input = "<inline>"
    elif static_path:
        statics, static_meta = load_static_cbom(static_path)
        static_input = str(static_path)
    else:
        raise CorrelationError("a static CBOM path or document is required")

    records, runtime_input = _load_runtime_records(
        runtime_path=runtime_path,
        runtime_records=runtime_records,
        actions=actions,
    )
    observations, window = _build_runtime_observations(
        records, actions, window_start_ns, window_end_ns
    )
    processing_time_ms = (time.perf_counter() - started) * 1000.0
    return _build_result(
        statics,
        observations,
        static_meta,
        {"records": len(records)},
        static_input,
        runtime_input,
        actions,
        window,
        ground_truth,
        processing_time_ms,
    )


def build_cyclonedx(result):
    """Build a CycloneDX 1.7 BOM for the correlation findings.

    The BOM is intentionally conservative about algorithm families: an
    observed algorithm string is only mapped to a CycloneDX family when it is an
    exact known family name. Unknown versions are omitted rather than invented.
    """
    components = []
    for index, finding in enumerate(result.get("findings") or []):
        static = next(
            (
                item
                for item in result.get("static_components") or []
                if item["component_id"] == finding.get("static_component_id")
            ),
            None,
        )
        runtime_refs = finding.get("runtime_refs") or []
        runtime = next(
            (
                item
                for item in result.get("runtime_observations") or []
                if item["observation_ref"] in runtime_refs
            ),
            None,
        )
        algorithm = None
        if static:
            algorithm = static.get("algorithm")
        if not algorithm and runtime:
            algorithm = runtime.get("algorithm")
        algorithm = algorithm or "Unknown"
        family, primitive = cbom.classify_algorithm(algorithm)

        properties = [
            {"name": "qfense:drift", "value": finding["drift"]},
            {
                "name": "qfense:confidence",
                "value": str(finding["confidence"]["score"]),
            },
            {
                "name": "qfense:confidence-label",
                "value": finding["confidence"]["label"],
            },
            {"name": "qfense:reason", "value": finding["reason"]},
        ]
        if static:
            properties.extend(
                [
                    {"name": "qfense:static-ref", "value": static["source_ref"]},
                    {
                        "name": "qfense:static-algorithm",
                        "value": static.get("algorithm") or UNRESOLVED,
                    },
                    {
                        "name": "qfense:static-version",
                        "value": static.get("version") or UNRESOLVED,
                    },
                ]
            )
            for occurrence in static.get("occurrences") or []:
                if occurrence.get("file"):
                    properties.append(
                        {
                            "name": "qfense:static-location",
                            "value": occurrence["file"]
                            + (
                                f":{occurrence['line']}"
                                if occurrence.get("line") is not None
                                else ""
                            ),
                        }
                    )
            if static.get("identity", {}).get("library_path"):
                properties.append(
                    {
                        "name": "qfense:library-path",
                        "value": static["identity"]["library_path"],
                    }
                )
        if runtime:
            properties.extend(
                [
                    {
                        "name": "qfense:runtime-ref",
                        "value": runtime["observation_ref"],
                    },
                    {
                        "name": "qfense:runtime-algorithm",
                        "value": runtime.get("algorithm") or UNRESOLVED,
                    },
                    {
                        "name": "qfense:runtime-library-path",
                        "value": runtime.get("library_path") or UNRESOLVED,
                    },
                    {
                        "name": "qfense:runtime-library-version",
                        "value": runtime.get("library_version") or UNRESOLVED,
                    },
                    {
                        "name": "qfense:pod-uid",
                        "value": runtime.get("pod_uid") or UNRESOLVED,
                    },
                    {
                        "name": "qfense:container-id",
                        "value": runtime.get("container_id") or UNRESOLVED,
                    },
                ]
            )

        component = {
            "type": "cryptographic-asset",
            "bom-ref": f"qfense-correlation-{finding['finding_id']}",
            "name": algorithm,
            "description": (
                f"QFense static/runtime correlation result: {finding['drift']}. "
                f"{finding['reason']}"
            ),
            "properties": properties,
            "cryptoProperties": {
                "assetType": "algorithm",
                "algorithmProperties": {
                    "primitive": primitive,
                    "cryptoFunctions": ["keygen"],
                },
            },
        }
        if static and static.get("version"):
            component["version"] = static["version"]
        if family:
            component["cryptoProperties"]["algorithmProperties"][
                "algorithmFamily"
            ] = family
        components.append(component)

    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "metadata": {
            "timestamp": result.get("generated_at") or _utc_now(),
            "component": {
                "type": "application",
                "name": "QFense Correlation Engine",
            },
            "properties": [
                {
                    "name": "qfense:correlation-schema",
                    "value": SCHEMA_VERSION,
                },
                {
                    "name": "qfense:monitoring-window-start-ns",
                    "value": str(
                        (result.get("monitoring_window") or {}).get("start_ns")
                    ),
                },
                {
                    "name": "qfense:monitoring-window-end-ns",
                    "value": str(
                        (result.get("monitoring_window") or {}).get("end_ns")
                    ),
                },
            ],
        },
        "components": components,
    }
    cbom.validate_cbom(document)
    return document


def _finding_lines(finding):
    lines = [
        f"### `{finding['finding_id']}` — {finding['drift']}",
        "",
        f"- Reason: {finding['reason']}",
        f"- Confidence: `{finding['confidence']['score']}` "
        f"({finding['confidence']['label']})",
    ]
    if finding.get("static_ref"):
        lines.append(f"- Static reference: `{finding['static_ref']}`")
    if finding.get("runtime_refs"):
        lines.append(
            "- Runtime references: "
            + ", ".join(f"`{ref}`" for ref in finding["runtime_refs"])
        )
    for evidence in finding.get("evidence") or []:
        if evidence.get("type") == "monitoring_window":
            continue
        details = ", ".join(
            f"{key}={value}"
            for key, value in evidence.items()
            if key not in {"type"} and value is not None
        )
        lines.append(f"- Evidence `{evidence.get('type')}`: {details}")
    lines.append("")
    return lines


def render_markdown(result):
    summary = result["summary"]
    metrics = result["metrics"]
    window = result["monitoring_window"]
    lines = [
        "# QFense static/runtime cryptographic correlation",
        "",
        f"Generated: `{result['generated_at']}`",
        "",
        "## Inputs",
        "",
        f"- Static inventory: `{result['inputs']['static']}`",
        f"- Runtime evidence: `{result['inputs']['runtime']}`",
        f"- Static CycloneDX version: `{result['inputs']['static_spec_version']}`",
        f"- Monitoring window: `{window['start_ns']}` to `{window['end_ns']}` "
        f"({window['source']})",
        "",
        "## Summary",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| Static components | {summary['static_components']} |",
        f"| Runtime observations | {summary['runtime_observations']} |",
        f"| Findings | {summary['findings']} |",
    ]
    for category in DRIFT_CATEGORIES:
        lines.append(f"| {category} | {summary['drift'][category]} |")
    lines.extend(
        [
            "",
            "## Evaluation metrics",
            "",
            "| Metric | Value |",
            "| --- | --- |",
            f"| Matching precision | {metrics['matching_precision']} |",
            f"| Matching recall | {metrics['matching_recall']} |",
            f"| False matches | {metrics['false_matches']} |",
            f"| Unresolved rate | {metrics['unresolved_rate']} |",
            f"| Processing time (ms) | {metrics['processing_time_ms']} |",
            f"| Static coverage | "
            f"{metrics['inventory_coverage']['static_matched_fraction']} |",
            f"| Runtime coverage | "
            f"{metrics['inventory_coverage']['runtime_matched_fraction']} |",
            "",
            "## Findings",
            "",
        ]
    )
    for category in DRIFT_CATEGORIES:
        items = [
            finding
            for finding in result["findings"]
            if finding["drift"] == category
        ]
        if not items:
            continue
        lines.extend([f"### {category} ({len(items)})", ""])
        for finding in items:
            lines.extend(_finding_lines(finding))

    lines.extend(
        [
            "## Interpretation and limitations",
            "",
            "- `STATIC_ONLY` means the component was not observed during the "
            "supplied monitoring window. It does not prove the component is "
            "unused.",
            "- `RUNTIME_ONLY` means the observation was not found in the supplied "
            "static inventory. It does not prove malicious behavior.",
            "- Unknown versions remain `UNRESOLVED`; the engine does not infer a "
            "version from a library filename or an algorithm name.",
            "- A match requires explicit component identity evidence (library "
            "path, pod UID or container ID). An algorithm-name-only overlap is "
            "not promoted to a match.",
            "- The current QFense-CBOM-Scanner emits CycloneDX 1.6 components "
            "with algorithm names and source locations but no versions or "
            "runtime identity. A baseline run is therefore expected to be "
            "unresolved rather than falsely matched.",
            "",
        ]
    )
    return "\n".join(lines)


def write_outputs(result, json_path=None, report_path=None, cyclonedx_path=None):
    if json_path:
        pathlib.Path(json_path).write_text(
            json.dumps(result, indent=2, sort_keys=False) + "\n",
            encoding="utf-8",
        )
    if report_path:
        pathlib.Path(report_path).write_text(
            render_markdown(result) + "\n", encoding="utf-8"
        )
    if cyclonedx_path:
        document = build_cyclonedx(result)
        pathlib.Path(cyclonedx_path).write_text(
            json.dumps(document, indent=2) + "\n", encoding="utf-8"
        )
    return result


def _parse_actions(value):
    if not value:
        return ()
    if value.strip().lower() == "all":
        return ()
    return tuple(
        item.strip() for item in value.split(",") if item.strip()
    )


def main(argv=None):
    parser = argparse.ArgumentParser(
        description=(
            "Correlate a QFense-CBOM-Scanner CycloneDX inventory with QFense "
            "runtime events without inventing component identity."
        )
    )
    parser.add_argument("--static", required=True, help="static CycloneDX CBOM")
    parser.add_argument(
        "--runtime",
        required=True,
        help="runtime v1.x JSON/JSONL events or a QFense SQLite database",
    )
    parser.add_argument(
        "--actions",
        default=",".join(DEFAULT_ACTIONS),
        help=(
            "comma-separated runtime actions to correlate, or 'all' "
            f"(default: {','.join(DEFAULT_ACTIONS)})"
        ),
    )
    parser.add_argument("--window-start-ns", type=int, default=None)
    parser.add_argument("--window-end-ns", type=int, default=None)
    parser.add_argument(
        "--ground-truth",
        default=None,
        help="optional JSON file with expected pairs and drift labels",
    )
    parser.add_argument("--json", dest="json_path", default=None)
    parser.add_argument("--report", dest="report_path", default=None)
    parser.add_argument("--cyclonedx", dest="cyclonedx_path", default=None)
    args = parser.parse_args(argv)

    try:
        result = correlate(
            static_path=args.static,
            runtime_path=args.runtime,
            actions=_parse_actions(args.actions),
            window_start_ns=args.window_start_ns,
            window_end_ns=args.window_end_ns,
            ground_truth=args.ground_truth,
        )
        write_outputs(
            result,
            json_path=args.json_path,
            report_path=args.report_path,
            cyclonedx_path=args.cyclonedx_path,
        )
    except (CorrelationError, EventValidationError) as exc:
        print(f"correlation error: {exc}", file=sys.stderr)
        return 2

    print(json.dumps(result["summary"], indent=2))
    print(json.dumps(result["metrics"], indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
