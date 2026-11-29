import os
import pathlib
import sqlite3
import sys
import tempfile
import threading
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

_TMP = tempfile.mkdtemp(prefix="qfense-phase1-dedup-")
os.environ["QFENSE_DB"] = os.path.join(_TMP, "bootstrap.db")

import web_dashboard as wd  # noqa: E402


EVENT = {
    "schema_version": "1.0",
    "event_id": "agent-dedup-100-7-0",
    "event_type": 2,
    "action": "Keygen Success",
    "pid": 7,
    "proc": "openssl",
    "cgroup_id": 11,
    "algo": "RSA",
    "timestamp_monotonic_ns": 100,
    "clock_domain": "monotonic",
    "source": "host-core-agent",
    "node": "qfense",
    "agent_instance": "agent-dedup",
    "container": "Host Process",
}

PHASE0_SCHEMA = """
CREATE TABLE events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    observed_at TEXT, pid INTEGER, process_name TEXT,
    container_id TEXT, event_type INTEGER, action TEXT,
    algorithm TEXT, risk TEXT, reason TEXT,
    event_id TEXT, timestamp_monotonic_ns INTEGER, clock_domain TEXT,
    source TEXT, node TEXT, agent_instance TEXT
)
"""


class DedupApiTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="qfense-phase1-dedup-api-")
        wd.DB_FILE = os.path.join(self.tmp, "qfense.db")
        wd.init_db()
        self.client = wd.app.test_client()

    def test_duplicate_event_id_inserts_once_and_is_idempotent(self):
        first = self.client.post("/api/v1/ingest", json=EVENT)
        second = self.client.post(
            "/api/v1/ingest", json=dict(EVENT, action="Keygen Success")
        )
        self.assertEqual(first.status_code, 200)
        self.assertEqual(second.status_code, 200)
        self.assertFalse(first.get_json()["duplicate"])
        self.assertTrue(second.get_json()["duplicate"])
        rows = self.client.get("/api/v1/events").get_json()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["event_id"], EVENT["event_id"])

    def test_duplicate_is_not_published_to_sse(self):
        subscription = wd.event_bus.subscribe()
        try:
            self.client.post("/api/v1/ingest", json=EVENT)
            self.client.post("/api/v1/ingest", json=EVENT)
            self.assertEqual(subscription.queue.qsize(), 1)
        finally:
            wd.event_bus.unsubscribe(subscription)

    def test_concurrent_inserts_of_same_event_id_create_one_row(self):
        errors = []

        def worker():
            try:
                for _ in range(5):
                    wd.save_event_to_db(
                        {
                            "observed_at": "2026-11-28T00:00:00Z",
                            "pid": 7,
                            "process_name": "openssl",
                            "container_id": "Host Process",
                            "event_type": 2,
                            "action": "Keygen Success",
                            "algorithm": "RSA",
                            "risk": "HIGH",
                            "reason": "test",
                            "event_id": "concurrent-event",
                            "timestamp_monotonic_ns": 100,
                            "clock_domain": "monotonic",
                            "source": "host-core-agent",
                            "node": "qfense",
                            "agent_instance": "agent-dedup",
                            "schema_version": "1.0",
                            "operation_id": None,
                        }
                    )
            except Exception as exc:  # pragma: no cover - failure path
                errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        self.assertEqual(errors, [])
        conn = sqlite3.connect(wd.DB_FILE)
        count = conn.execute(
            "SELECT COUNT(*) FROM events WHERE event_id='concurrent-event'"
        ).fetchone()[0]
        conn.close()
        self.assertEqual(count, 1)

    def test_distinct_event_ids_are_all_kept(self):
        self.client.post("/api/v1/ingest", json=EVENT)
        self.client.post("/api/v1/ingest", json=dict(EVENT, event_id="agent-dedup-100-7-1"))
        self.assertEqual(len(self.client.get("/api/v1/events").get_json()), 2)


class MigrationTests(unittest.TestCase):
    def test_phase0_duplicates_are_archived_and_uniqueness_is_enforced(self):
        tmp = tempfile.mkdtemp(prefix="qfense-phase1-migration-")
        path = os.path.join(tmp, "legacy.db")
        conn = sqlite3.connect(path)
        conn.execute(PHASE0_SCHEMA)
        rows = [
            ("2026-01-01T00:00:00Z", 1, "openssl", "Host Process", 2, "Keygen Success", "RSA", "e1"),
            ("2026-01-01T00:00:01Z", 1, "openssl", "Host Process", 2, "Keygen Success", "RSA", "e1"),
            ("2026-01-01T00:00:02Z", 2, "openssl", "Host Process", 2, "Keygen Success", "EC", "e2"),
        ]
        for observed, pid, proc, container, event_type, action, algo, event_id in rows:
            conn.execute(
                "INSERT INTO events (observed_at, pid, process_name, container_id, "
                "event_type, action, algorithm, event_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (observed, pid, proc, container, event_type, action, algo, event_id),
            )
        conn.commit()
        conn.close()

        wd.init_db(path)

        conn = sqlite3.connect(path)
        events = conn.execute(
            "SELECT event_id, pid, algorithm FROM events ORDER BY id"
        ).fetchall()
        archived = conn.execute(
            "SELECT event_id, pid, algorithm FROM events_dedup_archive ORDER BY archive_id"
        ).fetchall()
        migrations = [
            row[0] for row in conn.execute("SELECT version FROM schema_migrations ORDER BY version")
        ]
        indexes = {row[1] for row in conn.execute("PRAGMA index_list(events)")}
        columns = {row[1] for row in conn.execute("PRAGMA table_info(events)")}
        archive_columns = {
            row[1] for row in conn.execute("PRAGMA table_info(events_dedup_archive)")
        }
        conn.close()

        self.assertEqual(events, [("e1", 1, "RSA"), ("e2", 2, "EC")])
        self.assertEqual(archived, [("e1", 1, "RSA")])
        self.assertEqual(migrations, list(range(1, len(wd.MIGRATIONS) + 1)))
        self.assertIn("ux_events_event_id", indexes)
        self.assertIn("cgroup_id", columns)
        self.assertIn("cgroup_id", archive_columns)

        # Re-running init_db is idempotent.
        wd.init_db(path)
        conn = sqlite3.connect(path)
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM events").fetchone()[0], 2)
        self.assertEqual(
            conn.execute("SELECT COUNT(*) FROM events_dedup_archive").fetchone()[0], 1
        )
        conn.close()

    def test_legacy_rows_without_event_id_are_preserved(self):
        tmp = tempfile.mkdtemp(prefix="qfense-phase1-migration-null-")
        path = os.path.join(tmp, "legacy.db")
        conn = sqlite3.connect(path)
        conn.execute(PHASE0_SCHEMA)
        conn.execute(
            "INSERT INTO events (observed_at, pid, action, algorithm) "
            "VALUES ('2026-01-01T00:00:00Z', 9, 'Keygen Success', 'RSA')"
        )
        conn.commit()
        conn.close()

        wd.init_db(path)

        conn = sqlite3.connect(path)
        row = conn.execute(
            "SELECT event_id, schema_version, pid, algorithm FROM events"
        ).fetchone()
        conn.close()
        self.assertEqual(row, (None, None, 9, "RSA"))


if __name__ == "__main__":
    unittest.main()
