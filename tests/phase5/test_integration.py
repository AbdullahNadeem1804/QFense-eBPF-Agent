"""Integration tests for the Phase 5 adapter in the existing control plane."""

import json
import os
import pathlib
import sqlite3
import sys
import tempfile
import unittest

from helpers import clone, event, sequence

ROOT = pathlib.Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

_TMP = tempfile.mkdtemp(prefix="qfense-phase5-import-")
os.environ["QFENSE_DB"] = os.path.join(_TMP, "bootstrap.db")

import web_dashboard as wd  # noqa: E402

import risk_engine  # noqa: E402
from risk_engine import rules  # noqa: E402


LEGACY_SCHEMA = """
CREATE TABLE events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    observed_at TEXT, pid INTEGER, process_name TEXT,
    container_id TEXT, event_type INTEGER, action TEXT,
    algorithm TEXT, risk TEXT, reason TEXT
)
"""


class IngestIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="qfense-phase5-case-")
        wd.DB_FILE = os.path.join(self.tmp, "qfense.db")
        wd.init_db()
        self.client = wd.app.test_client()

    def _clear_events(self):
        conn = sqlite3.connect(wd.DB_FILE)
        conn.execute("DELETE FROM events")
        conn.commit()
        conn.close()

    def test_ingest_stores_explainable_assessment(self):
        raw = event("Keygen Success", "RSA", event_id="phase5-rsa")
        before = clone(raw)
        response = self.client.post("/api/v1/ingest", json=raw)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(raw, before)

        rows = self.client.get("/api/v1/events").get_json()
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["risk"], "HIGH")
        self.assertIn("HIGH:", row["reason"])
        self.assertEqual(row["assessment_version"], "1.0.0")
        self.assertEqual(row["assessment"]["severity"], "HIGH")
        self.assertEqual(row["assessment"]["algorithm"]["family"], "RSA")
        self.assertEqual(
            row["assessment"]["ruleset"]["hash"], rules.RULESET_HASH
        )
        self.assertEqual(
            row["assessment"]["confidence"]["methodology_version"],
            risk_engine.CONFIDENCE_METHODOLOGY_VERSION,
        )

    def test_post_quantum_ingest_is_info_not_safe(self):
        response = self.client.post(
            "/api/v1/ingest",
            json=event("Keygen Success", "ML-KEM-768", event_id="pqc-1"),
        )
        self.assertEqual(response.status_code, 200)
        row = self.client.get("/api/v1/events").get_json()[0]
        self.assertEqual(row["risk"], "INFO")
        self.assertNotEqual(row["risk"], "PQC_OBSERVED")
        self.assertIn(
            "not evidence of compliance",
            row["assessment"]["severity_reason"],
        )
        self.assertIsNone(
            row["assessment"]["recommendation"]["compliance_claim"]
        )

    def test_duplicate_ingest_is_idempotent(self):
        raw = event("Keygen Success", "RSA", event_id="dup-1")
        first = self.client.post("/api/v1/ingest", json=raw).get_json()
        second = self.client.post("/api/v1/ingest", json=raw).get_json()
        self.assertFalse(first["duplicate"])
        self.assertTrue(second["duplicate"])
        rows = self.client.get("/api/v1/events").get_json()
        self.assertEqual(len(rows), 1)

    def test_legacy_event_still_accepted_and_assessed(self):
        response = self.client.post(
            "/api/v1/ingest", json={"action": "Keygen Success"}
        )
        self.assertEqual(response.status_code, 200)
        row = self.client.get("/api/v1/events").get_json()[0]
        self.assertIsNone(row["event_id"])
        self.assertEqual(row["schema_version"], "0")
        self.assertEqual(row["risk"], "UNKNOWN")
        self.assertEqual(row["assessment"]["algorithm"]["family"], "unknown")

    def test_legacy_database_is_migrated_without_backfill(self):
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
        archive_columns = {
            row[1]
            for row in conn.execute("PRAGMA table_info(events_dedup_archive)")
        }
        row = conn.execute(
            "SELECT risk, assessment, assessment_version FROM events"
        ).fetchone()
        conn.close()

        self.assertTrue(set(wd.PHASE5_COLUMNS).issubset(columns))
        self.assertTrue(set(wd.PHASE5_COLUMNS).issubset(archive_columns))
        self.assertEqual(row, (None, None, None))

    def test_sse_payload_carries_the_decoded_assessment(self):
        subscription = wd.event_bus.subscribe()
        try:
            self.client.post(
                "/api/v1/ingest",
                json=event("Keygen Success", "RSA", event_id="sse-phase5"),
            )
            payload = subscription.queue.get(timeout=5)
        finally:
            wd.event_bus.unsubscribe(subscription)
        self.assertEqual(payload["event_id"], "sse-phase5")
        self.assertIsInstance(payload["assessment"], dict)
        self.assertEqual(payload["assessment"]["severity"], "HIGH")

    def test_assess_endpoint_explains_a_sequence_without_persisting(self):
        response = self.client.post(
            "/api/v1/assess", json={"events": sequence("EC")}
        )
        self.assertEqual(response.status_code, 200)
        body = response.get_json()
        self.assertEqual(body["status"], "success")
        self.assertEqual(body["assessment"]["severity"], "HIGH")
        self.assertEqual(body["assessment"]["algorithm"]["family"], "ECC")
        rows = self.client.get("/api/v1/events").get_json()
        self.assertEqual(rows, [])

    def test_assess_endpoint_reports_conflicting_sequences(self):
        response = self.client.post(
            "/api/v1/assess",
            json={
                "events": [
                    event("Keygen Success", "RSA", operation_id="op-x"),
                    event("Keygen Failed", "RSA", operation_id="op-x"),
                ]
            },
        )
        self.assertEqual(response.status_code, 200)
        assessment = response.get_json()["assessment"]
        self.assertEqual(assessment["severity"], "UNKNOWN")
        self.assertEqual(assessment["rules"][0]["id"], "QF-R5-009")

    def test_assess_endpoint_rejects_malformed_input(self):
        self.assertEqual(
            self.client.post("/api/v1/assess", json=None).status_code, 400
        )
        self.assertEqual(
            self.client.post("/api/v1/assess", json={"events": []}).status_code,
            400,
        )
        self.assertEqual(
            self.client.post(
                "/api/v1/assess", json={"events": ["not-an-event"]}
            ).status_code,
            400,
        )
        bad = event("Keygen Success", "RSA")
        bad["unknown_field"] = True
        self.assertEqual(
            self.client.post("/api/v1/assess", json=bad).status_code, 400
        )

    def test_assess_endpoint_cannot_claim_verified_parameters(self):
        payload = event("Keygen Success", "RSA")
        payload["parameters"] = {
            "source": "http",
            "verified": True,
            "values": {"modulus_bits": 1024},
        }
        # Unknown fields are rejected by the event schema, so a network caller
        # cannot assert verified parameters through this endpoint.
        response = self.client.post("/api/v1/assess", json=payload)
        self.assertEqual(response.status_code, 400)

    def test_rules_endpoint_exposes_version_and_hash(self):
        response = self.client.get("/api/v1/risk/rules")
        self.assertEqual(response.status_code, 200)
        body = response.get_json()
        self.assertEqual(body["ruleset_version"], risk_engine.RULESET_VERSION)
        self.assertEqual(body["ruleset_hash"], rules.RULESET_HASH)
        self.assertGreaterEqual(len(body["rules"]), 8)

    def test_calculate_risk_compatibility_projection(self):
        severity, reason = wd.calculate_risk("ML-KEM-768", "Keygen Success")
        self.assertEqual(severity, "INFO")
        self.assertNotEqual(severity, "PQC_OBSERVED")
        self.assertIn("compliance", reason)
        legacy = wd.calculate_risk("RSA", "Keygen Success")
        self.assertEqual(legacy[0], "HIGH")

    def test_ingest_rejects_invalid_schema_before_assessment(self):
        bad = event("Keygen Success", "RSA")
        bad["event_type"] = 9
        response = self.client.post("/api/v1/ingest", json=bad)
        self.assertEqual(response.status_code, 400)
        rows = self.client.get("/api/v1/events").get_json()
        self.assertEqual(rows, [])


if __name__ == "__main__":
    unittest.main()
