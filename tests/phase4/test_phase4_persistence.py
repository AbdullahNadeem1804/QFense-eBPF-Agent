"""Phase 4 persistence and Phase 5 compatibility tests.

The dashboard migration is additive: existing rows keep NULL provenance and a
v1.2 event keeps its adapter and resolved symbol verbatim. The Phase 5 risk
engine consumes the same event without rewriting it and without needing the
new fields.
"""

import copy
import os
import pathlib
import sqlite3
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

_TMP = tempfile.mkdtemp(prefix="qfense-phase4-persist-")
os.environ["QFENSE_DB"] = os.path.join(_TMP, "bootstrap.db")

import web_dashboard as wd  # noqa: E402

import risk_engine  # noqa: E402


EVENT = {
    "schema_version": "1.2",
    "event_id": "agent-phase4-100-2-1",
    "event_type": 2,
    "action": "Keygen Success",
    "pid": 2,
    "tgid": 2,
    "tid": 9,
    "proc": "gnutls_poc",
    "cgroup_id": 4242,
    "algo": "ECDSA",
    "timestamp_monotonic_ns": 100,
    "clock_domain": "monotonic",
    "source": "kubernetes-core-agent",
    "node": "qfense",
    "agent_instance": "agent-phase4",
    "process_start_time_ns": 987654321,
    "process_identity": "2:987654321",
    "library_id": 7,
    "library_path": "/usr/lib/x86_64-linux-gnu/libgnutls.so.30",
    "library_dev": 107,
    "library_ino": 575783,
    "implementation": "gnutls",
    "probe": "gnutls_privkey_generate2",
    "container": "aabbccddeeff",
    "container_id": "a" * 64,
    "pod_uid": "11111111-2222-3333-4444-555555555555",
    "namespace": "UNRESOLVED",
    "pod_name": "UNRESOLVED",
}


class Phase4PersistenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="qfense-phase4-db-")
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

    def test_phase4_columns_exist_on_events_and_archive(self):
        conn = sqlite3.connect(self.path)
        for table in ("events", "events_dedup_archive"):
            columns = {
                row[1]
                for row in conn.execute(f"PRAGMA table_info({table})").fetchall()
            }
            for name in wd.PHASE4_COLUMNS:
                self.assertIn(name, columns, f"{table}.{name}")
        conn.close()

    def test_v12_provenance_round_trips_through_ingest(self):
        response = self.client.post("/api/v1/ingest", json=EVENT)
        self.assertEqual(response.status_code, 200)
        row = self._row()
        self.assertEqual(row["schema_version"], "1.2")
        self.assertEqual(row["implementation"], "gnutls")
        self.assertEqual(row["probe"], "gnutls_privkey_generate2")
        self.assertEqual(row["algorithm"], "ECDSA")
        self.assertEqual(row["library_path"], EVENT["library_path"])

    def test_v11_events_keep_null_phase4_provenance(self):
        legacy = dict(EVENT)
        legacy["schema_version"] = "1.1"
        legacy.pop("implementation")
        legacy.pop("probe")
        legacy["event_id"] = "agent-phase4-v11"
        self.assertEqual(self.client.post("/api/v1/ingest", json=legacy).status_code, 200)
        row = self._row()
        self.assertEqual(row["schema_version"], "1.1")
        self.assertIsNone(row["implementation"])
        self.assertIsNone(row["probe"])

    def test_phase5_engine_accepts_v12_without_rewriting_it(self):
        raw = copy.deepcopy(EVENT)
        before = copy.deepcopy(raw)
        assessment = risk_engine.assess_event(raw)
        self.assertEqual(raw, before)
        self.assertEqual(assessment["severity"], "HIGH")
        # Provenance is not evidence of an algorithm or a key parameter.
        self.assertEqual(raw["implementation"], "gnutls")
        self.assertEqual(raw["probe"], "gnutls_privkey_generate2")

    def test_v12_go_started_only_event_is_accepted(self):
        started = dict(
            EVENT,
            event_id="agent-phase4-go-started",
            event_type=1,
            action="Keygen Started",
            proc="workload",
            algo="X25519",
            implementation="go",
            probe="crypto/ecdh.(*x25519Curve).GenerateKey",
            library_path="/workload",
        )
        self.assertEqual(self.client.post("/api/v1/ingest", json=started).status_code, 200)
        row = self._row()
        self.assertEqual(row["implementation"], "go")
        self.assertEqual(row["probe"], "crypto/ecdh.(*x25519Curve).GenerateKey")
        self.assertEqual(row["action"], "Keygen Started")


if __name__ == "__main__":
    unittest.main()
