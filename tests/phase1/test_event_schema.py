import os
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

_TMP = tempfile.mkdtemp(prefix="qfense-phase1-schema-")
os.environ["QFENSE_DB"] = os.path.join(_TMP, "bootstrap.db")

import qfense_schema as qs  # noqa: E402
import web_dashboard as wd  # noqa: E402


def valid_event(**overrides):
    event = {
        "schema_version": "1.0",
        "event_id": "agent-a-123456-42-0",
        "event_type": 2,
        "action": "Keygen Success",
        "pid": 42,
        "proc": "openssl",
        "cgroup_id": 1234,
        "algo": "RSA",
        "timestamp_monotonic_ns": 123456789,
        "clock_domain": "monotonic",
        "source": "host-core-agent",
        "node": "qfense",
        "agent_instance": "agent-a",
    }
    event.update(overrides)
    return event


class SchemaUnitTests(unittest.TestCase):
    def test_valid_v1_event_is_accepted(self):
        self.assertEqual(qs.validate_event(valid_event()), "1.0")

    def test_missing_required_field_is_rejected(self):
        event = valid_event()
        del event["agent_instance"]
        with self.assertRaises(qs.EventValidationError) as raised:
            qs.validate_event(event)
        self.assertEqual(raised.exception.schema_version, "1.0")
        self.assertTrue(any("agent_instance" in error for error in raised.exception.errors))

    def test_wrong_type_and_range_are_rejected(self):
        with self.assertRaises(qs.EventValidationError) as raised:
            qs.validate_event(valid_event(pid="42", event_type=9))
        message = " ".join(raised.exception.errors)
        self.assertIn("pid", message)
        self.assertIn("event_type", message)

    def test_unknown_field_is_rejected_by_strict_v1(self):
        with self.assertRaises(qs.EventValidationError) as raised:
            qs.validate_event(valid_event(unexpected_field="value"))
        self.assertIn("unexpected_field", " ".join(raised.exception.errors))

    def test_unsupported_schema_version_is_rejected(self):
        with self.assertRaises(qs.EventValidationError) as raised:
            qs.validate_event(valid_event(schema_version="2.0"))
        self.assertEqual(raised.exception.schema_version, "2.0")

    def test_unversioned_legacy_event_is_accepted(self):
        self.assertEqual(qs.validate_event({"action": "Keygen Success"}), "0")

    def test_legacy_bad_event_id_type_is_rejected(self):
        with self.assertRaises(qs.EventValidationError):
            qs.validate_event({"event_id": 17, "action": "Keygen Success"})

    def test_non_object_is_rejected(self):
        with self.assertRaises(qs.EventValidationError):
            qs.validate_event([1, 2])

    def test_rsa_event_remains_valid_v1(self):
        event = valid_event(algo="RSA")
        self.assertEqual(qs.validate_event(event), "1.0")


class ApiValidationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="qfense-phase1-api-")
        wd.DB_FILE = os.path.join(self.tmp, "qfense.db")
        wd.init_db()
        self.client = wd.app.test_client()

    def test_v1_event_is_persisted_with_version(self):
        response = self.client.post("/api/v1/ingest", json=valid_event())
        self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
        self.assertEqual(response.get_json()["duplicate"], False)
        row = self.client.get("/api/v1/events").get_json()[0]
        self.assertEqual(row["schema_version"], "1.0")
        self.assertEqual(row["event_id"], "agent-a-123456-42-0")

    def test_invalid_v1_event_is_rejected_with_400(self):
        event = valid_event()
        del event["pid"]
        response = self.client.post("/api/v1/ingest", json=event)
        self.assertEqual(response.status_code, 400)
        body = response.get_json()
        self.assertEqual(body["status"], "error")
        self.assertTrue(body["errors"])
        self.assertEqual(self.client.get("/api/v1/events").get_json(), [])

    def test_unknown_version_is_rejected_with_400(self):
        response = self.client.post(
            "/api/v1/ingest", json=valid_event(schema_version="9.9")
        )
        self.assertEqual(response.status_code, 400)

    def test_malformed_json_is_rejected_with_400(self):
        response = self.client.post(
            "/api/v1/ingest",
            data='{"schema_version":',
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 400)

    def test_operation_id_is_preserved_separately_from_event_id(self):
        response = self.client.post(
            "/api/v1/ingest",
            json=valid_event(operation_id="operation-7"),
        )
        self.assertEqual(response.status_code, 200)
        row = self.client.get("/api/v1/events").get_json()[0]
        self.assertEqual(row["event_id"], "agent-a-123456-42-0")
        self.assertEqual(row["operation_id"], "operation-7")
        self.assertNotEqual(row["event_id"], row["operation_id"])

    def test_legacy_event_is_stored_as_version_zero(self):
        response = self.client.post(
            "/api/v1/ingest", json={"action": "Keygen Success", "algo": "RSA"}
        )
        self.assertEqual(response.status_code, 200)
        row = self.client.get("/api/v1/events").get_json()[0]
        self.assertEqual(row["schema_version"], "0")


if __name__ == "__main__":
    unittest.main()
