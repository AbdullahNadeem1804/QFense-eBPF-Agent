import os
import pathlib
import sqlite3
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

_TMP = tempfile.mkdtemp(prefix="qfense-phase1-cgroup-")
os.environ["QFENSE_DB"] = os.path.join(_TMP, "bootstrap.db")

import web_dashboard as wd  # noqa: E402


def event(**overrides):
    value = {
        "schema_version": "1.0",
        "event_id": "agent-cgroup-1000-42-2",
        "event_type": 2,
        "action": "Keygen Success",
        "pid": 42,
        "proc": "openssl",
        "cgroup_id": 28419,
        "algo": "RSA",
        "timestamp_monotonic_ns": 1000,
        "clock_domain": "monotonic",
        "source": "host-core-agent",
        "node": "qfense",
        "agent_instance": "agent-cgroup",
    }
    value.update(overrides)
    return value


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

EVENTS_WITH_CGROUP = """
CREATE TABLE events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    observed_at TEXT, pid INTEGER, cgroup_id INTEGER, process_name TEXT,
    container_id TEXT, event_type INTEGER, action TEXT,
    algorithm TEXT, risk TEXT, reason TEXT,
    event_id TEXT, timestamp_monotonic_ns INTEGER, clock_domain TEXT,
    source TEXT, node TEXT, agent_instance TEXT,
    schema_version TEXT, operation_id TEXT
)
"""

ARCHIVE_WITHOUT_CGROUP = """
CREATE TABLE events_dedup_archive (
    archive_id INTEGER PRIMARY KEY AUTOINCREMENT,
    archived_at TEXT NOT NULL,
    original_id INTEGER,
    observed_at TEXT, pid INTEGER, process_name TEXT,
    container_id TEXT, event_type INTEGER, action TEXT,
    algorithm TEXT, risk TEXT, reason TEXT,
    event_id TEXT, timestamp_monotonic_ns INTEGER, clock_domain TEXT,
    source TEXT, node TEXT, agent_instance TEXT,
    schema_version TEXT, operation_id TEXT
)
"""


def columns(path, table):
    conn = sqlite3.connect(path)
    try:
        return {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}
    finally:
        conn.close()


def mark_migrations(path, versions):
    conn = sqlite3.connect(path)
    conn.execute(
        "CREATE TABLE IF NOT EXISTS schema_migrations ("
        "version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL, "
        "description TEXT NOT NULL)"
    )
    for version in versions:
        conn.execute(
            "INSERT OR REPLACE INTO schema_migrations "
            "(version, applied_at, description) VALUES (?, ?, ?)",
            (version, "2026-01-01T00:00:00Z", "test"),
        )
    conn.commit()
    conn.close()


class CgroupApiTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="qfense-phase1-cgroup-api-")
        wd.DB_FILE = os.path.join(self.tmp, "qfense.db")
        wd.init_db()
        self.client = wd.app.test_client()

    def test_migration_4_is_recorded(self):
        conn = sqlite3.connect(wd.DB_FILE)
        versions = [
            row[0]
            for row in conn.execute(
                "SELECT version FROM schema_migrations ORDER BY version"
            )
        ]
        conn.close()
        self.assertEqual(versions, list(range(1, len(wd.MIGRATIONS) + 1)))

    def test_v1_cgroup_id_round_trips_through_api(self):
        response = self.client.post("/api/v1/ingest", json=event())
        self.assertEqual(response.status_code, 200)
        row = self.client.get("/api/v1/events").get_json()[0]
        self.assertEqual(row["cgroup_id"], 28419)

    def test_legacy_cgroup_id_round_trips_through_api(self):
        legacy = {
            "event_type": 2,
            "action": "Keygen Success",
            "pid": 77,
            "proc": "openssl",
            "cgroup_id": 88,
            "algo": "RSA",
        }
        response = self.client.post("/api/v1/ingest", json=legacy)
        self.assertEqual(response.status_code, 200)
        row = self.client.get("/api/v1/events").get_json()[0]
        self.assertEqual(row["schema_version"], "0")
        self.assertEqual(row["cgroup_id"], 88)

    def test_missing_cgroup_id_stays_null(self):
        payload = event()
        del payload["cgroup_id"]
        # The v1 schema treats cgroup_id as optional for compatibility.
        response = self.client.post("/api/v1/ingest", json=payload)
        self.assertEqual(response.status_code, 200)
        row = self.client.get("/api/v1/events").get_json()[0]
        self.assertIsNone(row["cgroup_id"])

    def test_duplicate_keeps_the_first_cgroup_id(self):
        self.client.post("/api/v1/ingest", json=event(cgroup_id=111))
        response = self.client.post("/api/v1/ingest", json=event(cgroup_id=222))
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.get_json()["duplicate"])
        rows = self.client.get("/api/v1/events").get_json()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["cgroup_id"], 111)


class CgroupMigrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="qfense-phase1-cgroup-migration-")
        self.path = os.path.join(self.tmp, "legacy.db")

    def _connect(self):
        return sqlite3.connect(self.path)

    def test_phase0_database_gets_cgroup_columns_with_null_legacy_rows(self):
        conn = self._connect()
        conn.execute(PHASE0_SCHEMA)
        conn.execute(
            "INSERT INTO events (observed_at, pid, action, algorithm) "
            "VALUES ('2026-01-01T00:00:00Z', 7, 'Keygen Success', 'RSA')"
        )
        conn.commit()
        conn.close()

        wd.init_db(self.path)

        self.assertIn("cgroup_id", columns(self.path, "events"))
        self.assertIn("cgroup_id", columns(self.path, "events_dedup_archive"))
        conn = self._connect()
        row = conn.execute("SELECT pid, cgroup_id FROM events").fetchone()
        conn.close()
        self.assertEqual(row, (7, None))

    def test_archive_preserves_cgroup_id_when_duplicates_are_moved(self):
        conn = self._connect()
        conn.execute(EVENTS_WITH_CGROUP)
        conn.execute(
            "INSERT INTO events (pid, cgroup_id, process_name, action, algorithm, "
            "event_id) VALUES (1, 111, 'openssl', 'Keygen Success', 'RSA', 'dup')"
        )
        conn.execute(
            "INSERT INTO events (pid, cgroup_id, process_name, action, algorithm, "
            "event_id) VALUES (2, 222, 'openssl', 'Keygen Success', 'RSA', 'dup')"
        )
        conn.commit()
        conn.close()

        wd.init_db(self.path)

        conn = self._connect()
        events = conn.execute("SELECT event_id, cgroup_id FROM events").fetchall()
        archived = conn.execute(
            "SELECT event_id, cgroup_id FROM events_dedup_archive"
        ).fetchall()
        conn.close()
        self.assertEqual(events, [("dup", 111)])
        self.assertEqual(archived, [("dup", 222)])

    def test_migration_4_alters_an_existing_archive_additively(self):
        conn = self._connect()
        conn.execute(EVENTS_WITH_CGROUP)
        conn.execute(ARCHIVE_WITHOUT_CGROUP)
        conn.execute(
            "INSERT INTO events (pid, cgroup_id, process_name, action, algorithm, "
            "event_id) VALUES (1, 111, 'openssl', 'Keygen Success', 'RSA', 'e1')"
        )
        conn.execute(
            "INSERT INTO events_dedup_archive (archived_at, event_id) "
            "VALUES ('2026-01-01T00:00:00Z', 'old')"
        )
        conn.commit()
        conn.close()
        mark_migrations(self.path, [1, 2, 3])

        self.assertNotIn("cgroup_id", columns(self.path, "events_dedup_archive"))
        wd.init_db(self.path)

        self.assertIn("cgroup_id", columns(self.path, "events_dedup_archive"))
        conn = self._connect()
        archived = conn.execute(
            "SELECT event_id, cgroup_id FROM events_dedup_archive"
        ).fetchall()
        versions = [
            row[0]
            for row in conn.execute(
                "SELECT version FROM schema_migrations ORDER BY version"
            )
        ]
        conn.close()
        self.assertEqual(archived, [("old", None)])
        self.assertEqual(versions, list(range(1, len(wd.MIGRATIONS) + 1)))


if __name__ == "__main__":
    unittest.main()
