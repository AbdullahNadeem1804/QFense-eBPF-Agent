import os
import pathlib
import sqlite3
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

_TMP = tempfile.mkdtemp(prefix="qfense-phase0-api-")
os.environ["QFENSE_DB"] = os.path.join(_TMP, "bootstrap.db")

import web_dashboard as wd  # noqa: E402


LEGACY_SCHEMA = """
CREATE TABLE events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    observed_at TEXT, pid INTEGER, process_name TEXT,
    container_id TEXT, event_type INTEGER, action TEXT,
    algorithm TEXT, risk TEXT, reason TEXT
)
"""


class ApiProvenanceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="qfense-phase0-api-case-")
        wd.DB_FILE = os.path.join(self.tmp, "qfense.db")
        wd.init_db()
        self.client = wd.app.test_client()

        conn = sqlite3.connect(wd.DB_FILE)
        conn.execute("DELETE FROM events")
        conn.commit()
        conn.close()

    def _event(self, **overrides):
        event = {
            "event_id": "agent-abc-123456-42-0",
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
            "agent_instance": "agent-abc",
            "container": "Host Process",
        }
        event.update(overrides)
        return event

    def test_provenance_is_persisted_and_returned(self):
        response = self.client.post("/api/v1/ingest", json=self._event())
        self.assertEqual(response.status_code, 200)

        rows = self.client.get("/api/v1/events").get_json()
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["event_id"], "agent-abc-123456-42-0")
        self.assertEqual(row["timestamp_monotonic_ns"], 123456789)
        self.assertEqual(row["clock_domain"], "monotonic")
        self.assertEqual(row["source"], "host-core-agent")
        self.assertEqual(row["node"], "qfense")
        self.assertEqual(row["agent_instance"], "agent-abc")
        self.assertEqual(row["container_id"], "Host Process")
        self.assertEqual(row["algorithm"], "RSA")

    def test_observed_at_is_server_receive_time_not_kernel_time(self):
        self.client.post("/api/v1/ingest", json=self._event())
        row = self.client.get("/api/v1/events").get_json()[0]
        # Kernel monotonic nanoseconds must never be interpreted as UTC.
        self.assertNotEqual(row["observed_at"], "1970-01-01T00:02:03.456789Z")
        self.assertTrue(row["observed_at"].endswith("Z"))

    def test_null_body_is_rejected_with_400(self):
        response = self.client.post("/api/v1/ingest", json=None)
        self.assertEqual(response.status_code, 400)

    def test_array_body_is_rejected_with_400(self):
        response = self.client.post("/api/v1/ingest", json=[1, 2])
        self.assertEqual(response.status_code, 400)

    def test_missing_fields_are_accepted_for_backward_compatibility(self):
        response = self.client.post(
            "/api/v1/ingest", json={"action": "Keygen Success"}
        )
        self.assertEqual(response.status_code, 200)
        row = self.client.get("/api/v1/events").get_json()[0]
        self.assertIsNone(row["event_id"])
        self.assertIsNone(row["source"])
        self.assertEqual(row["container_id"], "UNRESOLVED")

    def test_legacy_database_is_migrated_in_place(self):
        path = os.path.join(self.tmp, "legacy.db")
        conn = sqlite3.connect(path)
        conn.execute(LEGACY_SCHEMA)
        conn.execute(
            "INSERT INTO events (observed_at, pid, action, algorithm) "
            "VALUES ('2026-01-01T00:00:00Z', 7, 'Keygen Success', 'RSA')"
        )
        conn.commit()
        conn.close()

        wd.init_db(path)

        conn = sqlite3.connect(path)
        columns = {row[1] for row in conn.execute("PRAGMA table_info(events)")}
        rows = conn.execute("SELECT pid, action, algorithm, event_id FROM events").fetchall()
        conn.close()

        self.assertTrue(set(wd.PROVENANCE_COLUMNS).issubset(columns))
        self.assertEqual(rows, [(7, "Keygen Success", "RSA", None)])


if __name__ == "__main__":
    unittest.main()
