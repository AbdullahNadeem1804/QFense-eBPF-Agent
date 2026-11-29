"""Phase 4 wire-contract tests for schema v1.2.

v1.2 is additive: it keeps every v1.1 field and adds the instrumentation
adapter (`implementation`) and the resolved symbol (`probe`). The tests also
 prove that v1.0 and v1.1 events are still accepted without being rewritten.
"""

import copy
import os
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

_TMP = tempfile.mkdtemp(prefix="qfense-phase4-schema-")
os.environ.setdefault("QFENSE_DB", os.path.join(_TMP, "bootstrap.db"))

import qfense_schema as qs  # noqa: E402


def v12_event(**overrides):
    event = {
        "schema_version": "1.2",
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
        "implementation": "openssl",
        "probe": "EVP_PKEY_generate",
        "container": "aabbccddeeff",
        "container_id": "a" * 64,
        "pod_uid": "11111111-2222-3333-4444-555555555555",
        "namespace": "UNRESOLVED",
        "pod_name": "UNRESOLVED",
    }
    event.update(overrides)
    return event


def v11_event(**overrides):
    event = v12_event()
    event["schema_version"] = "1.1"
    event.pop("implementation")
    event.pop("probe")
    event.update(overrides)
    return event


class Phase4SchemaTests(unittest.TestCase):
    def test_v12_accepts_every_adapter_identity(self):
        cases = {
            "openssl": "EVP_PKEY_CTX_new_from_name",
            "boringssl": "EVP_PKEY_CTX_new_id",
            "gnutls": "gnutls_privkey_generate2",
            "go": "crypto/ecdsa.GenerateKey",
            "UNRESOLVED": "UNRESOLVED",
        }
        for implementation, probe in cases.items():
            with self.subTest(implementation=implementation):
                event = v12_event(
                    implementation=implementation, probe=probe
                )
                self.assertEqual(qs.validate_event(event), "1.2")

    def test_v12_requires_implementation_and_probe(self):
        for field in ("implementation", "probe"):
            with self.subTest(field=field):
                event = v12_event()
                event.pop(field)
                with self.assertRaises(qs.EventValidationError) as raised:
                    qs.validate_event(event)
                self.assertTrue(
                    any(field in error for error in raised.exception.errors),
                    raised.exception.errors,
                )

    def test_v12_rejects_unknown_implementation(self):
        for value in ("", "libcrypto", "nss", "OpenSSL", None):
            with self.subTest(value=value):
                with self.assertRaises(qs.EventValidationError):
                    qs.validate_event(v12_event(implementation=value))

    def test_v12_rejects_empty_probe_and_unknown_fields(self):
        with self.assertRaises(qs.EventValidationError):
            qs.validate_event(v12_event(probe=""))
        with self.assertRaises(qs.EventValidationError):
            qs.validate_event(v12_event(surprise="value"))

    def test_v12_still_requires_the_v11_identity_fields(self):
        for field in (
            "process_start_time_ns",
            "process_identity",
            "library_path",
            "container",
            "pod_uid",
        ):
            with self.subTest(field=field):
                event = v12_event()
                event.pop(field)
                with self.assertRaises(qs.EventValidationError):
                    qs.validate_event(event)

    def test_v11_events_remain_valid_and_do_not_gain_phase4_fields(self):
        event = v11_event()
        before = copy.deepcopy(event)
        self.assertEqual(qs.validate_event(event), "1.1")
        self.assertEqual(event, before)
        self.assertNotIn("implementation", event)
        self.assertNotIn("probe", event)

    def test_v11_rejects_phase4_fields_instead_of_silently_downgrading(self):
        with self.assertRaises(qs.EventValidationError):
            qs.validate_event(
                v11_event(implementation="openssl", probe="EVP_PKEY_generate")
            )

    def test_v10_events_remain_valid(self):
        event = {
            "schema_version": "1.0",
            "event_id": "agent-v10-1-1-1",
            "event_type": 2,
            "action": "Keygen Success",
            "pid": 1,
            "proc": "openssl",
            "algo": "RSA",
            "timestamp_monotonic_ns": 1,
            "clock_domain": "monotonic",
            "source": "host-core-agent",
            "node": "qfense",
            "agent_instance": "agent-v10",
        }
        self.assertEqual(qs.validate_event(event), "1.0")

    def test_unversioned_legacy_events_may_carry_phase4_provenance(self):
        event = v12_event()
        event.pop("schema_version")
        # Legacy acceptance is intentionally loose, but a string value still
        # has to be a string rather than being guessed or coerced.
        self.assertEqual(qs.validate_event(event), "0")
        event["implementation"] = 7
        with self.assertRaises(qs.EventValidationError):
            qs.validate_event(event)


if __name__ == "__main__":
    unittest.main()
