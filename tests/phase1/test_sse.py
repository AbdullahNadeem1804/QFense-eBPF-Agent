import os
import pathlib
import queue
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

_TMP = tempfile.mkdtemp(prefix="qfense-phase1-sse-")
os.environ["QFENSE_DB"] = os.path.join(_TMP, "bootstrap.db")
os.environ["QFENSE_SSE_QUEUE_SIZE"] = "2"
os.environ["QFENSE_SSE_HEARTBEAT"] = "0.01"

import web_dashboard as wd  # noqa: E402


def event(event_id="sse-event-1"):
    return {
        "schema_version": "1.0",
        "event_id": event_id,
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
        "agent_instance": "agent-sse",
    }


class EventBusTests(unittest.TestCase):
    def test_multiple_clients_each_receive_the_event(self):
        bus = wd.EventBus(maxsize=10)
        first = bus.subscribe()
        second = bus.subscribe()
        try:
            self.assertEqual(bus.publish({"event_id": "e1"}), 0)
            self.assertEqual(first.queue.get_nowait(), {"event_id": "e1"})
            self.assertEqual(second.queue.get_nowait(), {"event_id": "e1"})
        finally:
            bus.unsubscribe(first)
            bus.unsubscribe(second)
        self.assertEqual(bus.subscriber_count, 0)

    def test_slow_client_is_bounded_and_drops_oldest(self):
        bus = wd.EventBus(maxsize=2)
        slow = bus.subscribe()
        fast = bus.subscribe()
        try:
            for index in range(5):
                bus.publish({"event_id": f"e{index}"})

            self.assertEqual(slow.queue.qsize(), 2)
            self.assertEqual(fast.queue.qsize(), 2)
            self.assertEqual(
                [slow.queue.get_nowait(), slow.queue.get_nowait()],
                [{"event_id": "e3"}, {"event_id": "e4"}],
            )
            self.assertEqual(slow.dropped, 3)
            self.assertEqual(fast.dropped, 3)
        finally:
            bus.unsubscribe(slow)
            bus.unsubscribe(fast)

    def test_one_client_does_not_consume_another_clients_event(self):
        bus = wd.EventBus(maxsize=10)
        first = bus.subscribe()
        try:
            bus.publish({"event_id": "only-one"})
            self.assertEqual(first.queue.get_nowait(), {"event_id": "only-one"})
            with self.assertRaises(queue.Empty):
                first.queue.get_nowait()
        finally:
            bus.unsubscribe(first)

    def test_ingest_publishes_only_new_events(self):
        tmp = tempfile.mkdtemp(prefix="qfense-phase1-sse-api-")
        wd.DB_FILE = os.path.join(tmp, "qfense.db")
        wd.init_db()
        client = wd.app.test_client()
        subscription = wd.event_bus.subscribe()
        try:
            first = client.post("/api/v1/ingest", json=event("sse-new"))
            second = client.post("/api/v1/ingest", json=event("sse-new"))
            self.assertEqual(first.status_code, 200)
            self.assertEqual(second.status_code, 200)
            self.assertTrue(second.get_json()["duplicate"])
            self.assertEqual(subscription.queue.qsize(), 1)
            payload = subscription.queue.get_nowait()
            self.assertEqual(payload["event_id"], "sse-new")
        finally:
            wd.event_bus.unsubscribe(subscription)

    def test_stream_route_declares_sse_response(self):
        tmp = tempfile.mkdtemp(prefix="qfense-phase1-sse-route-")
        wd.DB_FILE = os.path.join(tmp, "qfense.db")
        wd.init_db()
        client = wd.app.test_client()
        response = client.get("/stream", buffered=False)
        try:
            self.assertEqual(response.status_code, 200)
            self.assertTrue(response.mimetype.startswith("text/event-stream"))
            self.assertEqual(response.headers["Cache-Control"], "no-cache")
            self.assertEqual(response.headers["X-Accel-Buffering"], "no")
        finally:
            response.close()
        self.assertEqual(wd.event_bus.subscriber_count, 0)


if __name__ == "__main__":
    unittest.main()
