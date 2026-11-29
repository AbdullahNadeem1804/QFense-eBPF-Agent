import os
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

_TMP = tempfile.mkdtemp(prefix="qfense-phase2-schema-")
os.environ.setdefault("QFENSE_DB", os.path.join(_TMP, "bootstrap.db"))

import qfense_schema as qs  # noqa: E402


def v11_event(**overrides):
    event = {
        "schema_version": "1.1",
        "event_id": "agent-1-100-2-1",
        "event_type": 2,
        "action": "Keygen Success",
        "pid": 2,
        "tgid": 2,
        "tid": 9,
        "proc": "openssl",
        "cgroup_id": 1234,
        "algo": "RSA",
        "timestamp_monotonic_ns": 100,
        "clock_domain": "monotonic",
        "source": "kubernetes-core-agent",
        "node": "qfense",
        "agent_instance": "agent-abc",
        "process_start_time_ns": 123456789,
        "process_identity": "2:123456789",
        "library_id": 7,
        "library_path": "/usr/lib/x86_64-linux-gnu/libcrypto.so.3",
        "library_dev": 107,
        "library_ino": 575783,
        "container": "aabbccddeeff",
        "container_id": "a" * 64,
        "pod_uid": "11111111-2222-3333-4444-555555555555",
        "namespace": "UNRESOLVED",
        "pod_name": "UNRESOLVED",
    }
    event.update(overrides)
    return event


def v10_event(**overrides):
    event = {
        "schema_version": "1.0",
        "event_id": "agent-1-100-2-1",
        "event_type": 2,
        "action": "Keygen Success",
        "pid": 2,
        "proc": "openssl",
        "algo": "RSA",
        "timestamp_monotonic_ns": 100,
        "clock_domain": "monotonic",
        "source": "host-core-agent",
        "node": "qfense",
        "agent_instance": "agent-abc",
    }
    event.update(overrides)
    return event


class SchemaV11Tests(unittest.TestCase):
    def test_v11_event_is_accepted_and_reports_its_version(self):
        self.assertEqual(qs.validate_event(v11_event()), "1.1")

    def test_v10_event_remains_valid(self):
        self.assertEqual(qs.validate_event(v10_event()), "1.0")

    def test_v11_requires_process_and_library_identity(self):
        for field in (
            "tgid",
            "tid",
            "process_start_time_ns",
            "process_identity",
            "library_id",
            "library_path",
            "library_dev",
            "library_ino",
            "container",
            "container_id",
            "pod_uid",
            "namespace",
            "pod_name",
        ):
            with self.subTest(field=field):
                event = v11_event()
                event.pop(field)
                with self.assertRaises(qs.EventValidationError) as raised:
                    qs.validate_event(event)
                self.assertTrue(
                    any(field in error for error in raised.exception.errors),
                    raised.exception.errors,
                )

    def test_v11_rejects_unknown_fields(self):
        with self.assertRaises(qs.EventValidationError):
            qs.validate_event(v11_event(surprise="value"))

    def test_v11_allows_unresolved_identity_instead_of_guessing(self):
        event = v11_event(
            process_start_time_ns=0,
            process_identity="UNRESOLVED",
            library_id=0,
            library_path="UNRESOLVED",
            library_dev=0,
            library_ino=0,
            container="UNRESOLVED",
            container_id="UNRESOLVED",
            pod_uid="UNRESOLVED",
        )
        self.assertEqual(qs.validate_event(event), "1.1")

    def test_v11_rejects_negative_identity_numbers(self):
        for field in ("tgid", "tid", "library_dev", "library_ino"):
            with self.subTest(field=field):
                with self.assertRaises(qs.EventValidationError):
                    qs.validate_event(v11_event(**{field: -1}))

    def test_unsupported_version_still_rejected(self):
        with self.assertRaises(qs.EventValidationError) as raised:
            qs.validate_event(v11_event(schema_version="2.0"))
        self.assertEqual(raised.exception.schema_version, "2.0")


if __name__ == "__main__":
    unittest.main()
