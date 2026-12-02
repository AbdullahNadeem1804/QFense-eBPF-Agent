import io
import json
import os
import pathlib
import sqlite3
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

_TMP = tempfile.mkdtemp(prefix="qfense-phase1-pipeline-")
os.environ["QFENSE_DB"] = os.path.join(_TMP, "bootstrap.db")

import bridge  # noqa: E402
import web_dashboard as wd  # noqa: E402


def loader_event(index=0, event_id="agent-v1-1000-1234-0"):
    return {
        "schema_version": "1.0",
        "event_id": event_id,
        "event_type": index,
        "action": ["Context Created", "Keygen Started", "Keygen Success"][index],
        "pid": 1234,
        "proc": "openssl",
        "cgroup_id": 4321,
        "algo": "RSA",
        "timestamp_monotonic_ns": 1000 + index,
        "clock_domain": "monotonic",
        "source": "kubernetes-core-agent",
        "node": "qfense",
        "agent_instance": "agent-v1",
    }


class V1PipelineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="qfense-phase1-pipeline-case-")
        wd.DB_FILE = os.path.join(self.tmp, "qfense.db")
        wd.init_db()
        self.client = wd.app.test_client()

    def _post(self, item, url, timeout):
        return self.client.post("/api/v1/ingest", json=item)

    def test_three_v1_events_survive_and_replay_is_deduplicated(self):
        events = [
            loader_event(index, f"agent-v1-1000-1234-{index}") for index in range(3)
        ]
        lines = [json.dumps(item) + "\n" for item in events]

        stats = bridge.stream_events(
            lines,
            "http://dashboard/api/v1/ingest",
            source="kubernetes-core-agent",
            resolver=lambda pid: "Host Process",
            post=self._post,
            out=io.StringIO(),
        )
        self.assertEqual(stats["received"], 3)
        self.assertEqual(stats["delivered"], 3)
        self.assertEqual(stats["schema_errors"], 0)

        replay = bridge.stream_events(
            lines,
            "http://dashboard/api/v1/ingest",
            source="kubernetes-core-agent",
            resolver=lambda pid: "Host Process",
            post=self._post,
            out=io.StringIO(),
        )
        self.assertEqual(replay["delivered"], 3)
        self.assertEqual(replay["duplicates"], 3)

        rows = self.client.get("/api/v1/events").get_json()
        self.assertEqual(len(rows), 3)
        self.assertEqual({row["event_id"] for row in rows}, {item["event_id"] for item in events})
        self.assertEqual({row["schema_version"] for row in rows}, {"1.0"})
        self.assertEqual({row["node"] for row in rows}, {"qfense"})

    def test_bridge_rejects_invalid_v1_before_api(self):
        bad = loader_event()
        del bad["source"]
        stats = bridge.stream_events(
            [json.dumps(bad) + "\n"],
            "http://dashboard/api/v1/ingest",
            post=self._post,
            out=io.StringIO(),
        )
        self.assertEqual(stats["schema_errors"], 1)
        self.assertEqual(self.client.get("/api/v1/events").get_json(), [])

    def test_legacy_live_agent_event_still_reaches_database(self):
        legacy = {
            "event_type": 2,
            "action": "Keygen Success",
            "pid": 77,
            "proc": "openssl",
            "cgroup_id": 88,
            "algo": "RSA",
        }
        stats = bridge.stream_events(
            [json.dumps(legacy) + "\n"],
            "http://dashboard/api/v1/ingest",
            resolver=lambda pid: "UNRESOLVED",
            post=self._post,
            out=io.StringIO(),
        )
        self.assertEqual(stats["delivered"], 1)
        row = self.client.get("/api/v1/events").get_json()[0]
        self.assertEqual(row["schema_version"], "0")
        self.assertIsNone(row["event_id"])
        self.assertEqual(row["container_id"], "UNRESOLVED")


if __name__ == "__main__":
    unittest.main()
