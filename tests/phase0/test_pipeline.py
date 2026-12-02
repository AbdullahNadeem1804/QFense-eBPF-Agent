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

import bridge  # noqa: E402
import web_dashboard as wd  # noqa: E402


class LoaderToApiPipelineTests(unittest.TestCase):
    """Loader-shaped JSON -> bridge -> Flask -> SQLite -> API."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="qfense-phase0-pipeline-")
        wd.DB_FILE = os.path.join(self.tmp, "qfense.db")
        wd.init_db()
        self.client = wd.app.test_client()

        conn = sqlite3.connect(wd.DB_FILE)
        conn.execute("DELETE FROM events")
        conn.commit()
        conn.close()

    def test_event_id_survives_the_whole_pipeline(self):
        loader_event = {
            "event_id": "agent-qfense-boot-987654321-1234-2",
            "event_type": 2,
            "action": "Keygen Success",
            "pid": 1234,
            "proc": "openssl",
            "cgroup_id": 4321,
            "algo": "RSA",
            "timestamp_monotonic_ns": 987654321,
            "clock_domain": "monotonic",
            "source": "host-core-agent",
            "node": "qfense",
            "agent_instance": "agent-qfense-boot",
        }

        def post(event, url, timeout):
            response = self.client.post("/api/v1/ingest", json=event)
            self.assertEqual(response.status_code, 200, response.get_data(as_text=True))
            return response

        stats = bridge.stream_events(
            [json.dumps(loader_event) + "\n"],
            "http://dashboard/api/v1/ingest",
            source="host-core-agent",
            resolver=lambda pid: "Host Process",
            post=post,
            out=io.StringIO(),
        )
        self.assertEqual(stats["delivered"], 1)

        rows = self.client.get("/api/v1/events").get_json()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["event_id"], loader_event["event_id"])
        self.assertEqual(
            rows[0]["timestamp_monotonic_ns"], loader_event["timestamp_monotonic_ns"]
        )
        self.assertEqual(rows[0]["source"], "host-core-agent")
        self.assertEqual(rows[0]["node"], "qfense")
        self.assertEqual(rows[0]["agent_instance"], "agent-qfense-boot")

    def test_three_events_keep_three_distinct_ids(self):
        events = [
            {
                "event_id": f"agent-a-{index}",
                "event_type": index,
                "action": action,
                "pid": 555,
                "proc": "openssl",
                "algo": "RSA",
                "timestamp_monotonic_ns": 1000 + index,
                "clock_domain": "monotonic",
                "source": "kubernetes-core-agent",
                "node": "qfense",
                "agent_instance": "agent-a",
            }
            for index, action in enumerate(
                ["Context Created", "Keygen Started", "Keygen Success"]
            )
        ]

        def post(event, url, timeout):
            return self.client.post("/api/v1/ingest", json=event)

        bridge.stream_events(
            [json.dumps(event) + "\n" for event in events],
            "http://dashboard/api/v1/ingest",
            resolver=lambda pid: "Host Process",
            post=post,
            out=io.StringIO(),
        )

        rows = self.client.get("/api/v1/events").get_json()
        ids = {row["event_id"] for row in rows}
        self.assertEqual(len(rows), 3)
        self.assertEqual(len(ids), 3)


if __name__ == "__main__":
    unittest.main()
