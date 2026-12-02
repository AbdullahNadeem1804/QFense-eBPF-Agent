"""Shared fixtures for the Phase 5 risk-engine tests."""

import copy
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

ACTION_EVENT_TYPES = {
    "Context Created": 0,
    "Keygen Started": 1,
    "Keygen Success": 2,
    "Keygen Failed": 3,
}


def event(action="Keygen Success", algo="RSA", event_id=None, drop=(), **overrides):
    """Build a complete v1.1 event with deterministic defaults."""
    payload = {
        "schema_version": "1.1",
        "event_id": event_id or f"evt-{action.replace(' ', '-').lower()}-{str(algo).lower()}",
        "event_type": ACTION_EVENT_TYPES.get(action, 2),
        "action": action,
        "pid": 4242,
        "tgid": 4242,
        "tid": 4242,
        "proc": "openssl",
        "algo": algo,
        "timestamp_monotonic_ns": 1_000_000,
        "clock_domain": "monotonic",
        "source": "host-core-agent",
        "node": "qfense",
        "agent_instance": "agent-test",
        "process_start_time_ns": 900_000,
        "process_identity": "4242:900000",
        "library_id": 7,
        "library_path": "/usr/lib/x86_64-linux-gnu/libcrypto.so.3",
        "library_dev": 2049,
        "library_ino": 123456,
        "container": "Host Process",
        "container_id": "UNRESOLVED",
        "pod_uid": "UNRESOLVED",
        "namespace": "UNRESOLVED",
        "pod_name": "UNRESOLVED",
    }
    for name in drop:
        payload.pop(name, None)
    payload.update(overrides)
    return payload


def sequence(algo="RSA", operation_id="op-1"):
    """A complete, successful lifecycle for one operation."""
    return [
        event("Context Created", algo, event_id="ctx", operation_id=operation_id),
        event("Keygen Started", algo, event_id="start", operation_id=operation_id),
        event("Keygen Success", algo, event_id="ok", operation_id=operation_id),
    ]


def clone(value):
    return copy.deepcopy(value)
