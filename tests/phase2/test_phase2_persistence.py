import os
import pathlib
import sqlite3
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

_TMP = tempfile.mkdtemp(prefix="qfense-phase2-persist-")
os.environ["QFENSE_DB"] = os.path.join(_TMP, "bootstrap.db")

import web_dashboard as wd  # noqa: E402


EVENT = {
    "schema_version": "1.1",
    "event_id": "agent-phase2-100-2-1",
    "event_type": 2,
    "action": "Keygen Success",
    "pid": 2,
    "tgid": 2,
    "tid": 9,
    "proc": "openssl",
    "cgroup_id": 4242,
    "algo": "RSA",
    "timestamp_monotonic_ns": 100,
    "clock_domain": "monotonic",
    "source": "kubernetes-core-agent",
    "node": "qfense",
    "agent_instance": "agent-phase2",
    "process_start_time_ns": 987654321,
    "process_identity": "2:987654321",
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


class Phase2PersistenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="qfense-phase2-db-")
        self.path = os.path.join(self.tmp, "qfense.db")
        wd.DB_FILE = self.path
        wd.init_db(self.path)
        self.client = wd.app.test_client()

    def _row(self):
        conn = sqlite3.connect(self.path)
        conn.row_factory = sqlite3.Row
        row = conn.execute("SELECT * FROM events ORDER BY id DESC LIMIT 1").fetchone()
        conn.close()
        return row

    def test_phase2_columns_exist_on_events_and_archive(self):
        conn = sqlite3.connect(self.path)
        for table in ("events", "events_dedup_archive"):
            columns = {
                row[1]
                for row in conn.execute(f"PRAGMA table_info({table})").fetchall()
            }
            for name in wd.PHASE2_COLUMNS:
                self.assertIn(name, columns, f"{table}.{name}")
        conn.close()

    def test_v11_identity_round_trips_through_ingest(self):
        response = self.client.post("/api/v1/ingest", json=EVENT)
        self.assertEqual(response.status_code, 200)
        row = self._row()
        self.assertEqual(row["schema_version"], "1.1")
        self.assertEqual(row["tgid"], 2)
        self.assertEqual(row["tid"], 9)
        self.assertEqual(row["process_start_time_ns"], 987654321)
        self.assertEqual(row["process_identity"], "2:987654321")
        self.assertEqual(row["library_id"], 7)
        self.assertEqual(
            row["library_path"], "/usr/lib/x86_64-linux-gnu/libcrypto.so.3"
        )
        self.assertEqual(row["library_dev"], 107)
        self.assertEqual(row["library_ino"], 575783)
        self.assertEqual(row["container_id"], "aabbccddeeff")
        self.assertEqual(row["container_full_id"], "a" * 64)
        self.assertEqual(
            row["pod_uid"], "11111111-2222-3333-4444-555555555555"
        )
        self.assertEqual(row["namespace"], "UNRESOLVED")
        self.assertEqual(row["pod_name"], "UNRESOLVED")

    def test_v10_events_keep_null_phase2_identity(self):
        legacy = {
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
        response = self.client.post("/api/v1/ingest", json=legacy)
        self.assertEqual(response.status_code, 200)
        row = self._row()
        self.assertEqual(row["schema_version"], "1.0")
        self.assertIsNone(row["process_identity"])
        self.assertIsNone(row["library_ino"])
        self.assertIsNone(row["pod_uid"])

    def test_two_processes_sharing_an_inode_keep_distinct_process_identity(self):
        first = dict(EVENT, event_id="agent-shared-1", pid=10, tgid=10)
        second = dict(
            EVENT,
            event_id="agent-shared-2",
            pid=11,
            tgid=11,
            process_start_time_ns=987654999,
            process_identity="11:987654999",
        )
        self.assertEqual(self.client.post("/api/v1/ingest", json=first).status_code, 200)
        self.assertEqual(self.client.post("/api/v1/ingest", json=second).status_code, 200)
        conn = sqlite3.connect(self.path)
        rows = conn.execute(
            "SELECT pid, library_ino, process_identity FROM events ORDER BY id"
        ).fetchall()
        conn.close()
        self.assertEqual(rows[0][1], rows[1][1])
        self.assertNotEqual(rows[0][2], rows[1][2])

    def test_reused_pid_with_new_start_time_is_a_distinct_identity(self):
        before = dict(
            EVENT,
            event_id="agent-pid-before",
            pid=77,
            tgid=77,
            process_identity="77:987654321",
        )
        after = dict(
            EVENT,
            event_id="agent-pid-after",
            pid=77,
            tgid=77,
            process_start_time_ns=999999999,
            process_identity="77:999999999",
        )
        self.assertEqual(self.client.post("/api/v1/ingest", json=before).status_code, 200)
        self.assertEqual(self.client.post("/api/v1/ingest", json=after).status_code, 200)
        conn = sqlite3.connect(self.path)
        identities = [
            row[0]
            for row in conn.execute(
                "SELECT process_identity FROM events WHERE pid = 77 ORDER BY id"
            )
        ]
        conn.close()
        self.assertEqual(identities, ["77:987654321", "77:999999999"])

    def test_migration_is_idempotent(self):
        wd.init_db(self.path)
        conn = sqlite3.connect(self.path)
        versions = [
            row[0]
            for row in conn.execute(
                "SELECT version FROM schema_migrations ORDER BY version"
            )
        ]
        conn.close()
        self.assertEqual(versions, list(range(1, len(wd.MIGRATIONS) + 1)))


if __name__ == "__main__":
    unittest.main()
