import io
import json
import os
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import bridge  # noqa: E402


def event(**overrides):
    value = {
        "schema_version": "1.0",
        "event_id": "bridge-event-1",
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
        "agent_instance": "agent-bridge",
    }
    value.update(overrides)
    return value


class FakeResponse:
    def __init__(self, status_code=200, text="", payload=None):
        self.status_code = status_code
        self.text = text
        self._payload = payload or {}

    def get_json(self, silent=False):
        return self._payload


class FakeSession:
    def __init__(self, response=None, exception=None):
        self.response = response or FakeResponse()
        self.exception = exception
        self.calls = 0

    def post(self, url, json=None, timeout=None):
        self.calls += 1
        if self.exception:
            raise self.exception
        return self.response


class RetryTests(unittest.TestCase):
    def test_transient_failures_are_retried_then_delivered(self):
        calls = []

        def post(event, url, timeout):
            calls.append(event["event_id"])
            if len(calls) < 3:
                raise bridge.BridgeError("dashboard down", retryable=True)
            return FakeResponse()

        stats = {"retries": 0}
        delays = []
        bridge.deliver_with_retry(
            event(),
            "http://dashboard/ingest",
            5.0,
            post,
            retries=2,
            backoff=0.5,
            sleep=delays.append,
            out=io.StringIO(),
            stats=stats,
        )
        self.assertEqual(len(calls), 3)
        self.assertEqual(delays, [0.5, 1.0])
        self.assertEqual(stats["retries"], 2)

    def test_permanent_failure_is_not_retried(self):
        calls = []

        def post(event, url, timeout):
            calls.append(1)
            raise bridge.BridgeError("bad request", retryable=False, status=400)

        with self.assertRaises(bridge.BridgeError):
            bridge.deliver_with_retry(
                event(), "http://dashboard/ingest", 5.0, post, retries=5
            )
        self.assertEqual(len(calls), 1)

    def test_forward_event_classifies_http_errors(self):
        session = FakeSession(FakeResponse(status_code=503, text="unavailable"))
        with self.assertRaises(bridge.BridgeError) as raised:
            bridge.forward_event(event(), "http://dashboard/ingest", session=session)
        self.assertTrue(raised.exception.retryable)
        self.assertEqual(raised.exception.status, 503)

        session = FakeSession(FakeResponse(status_code=400, text="bad"))
        with self.assertRaises(bridge.BridgeError) as raised:
            bridge.forward_event(event(), "http://dashboard/ingest", session=session)
        self.assertFalse(raised.exception.retryable)

    def test_forward_event_timeout_is_retryable(self):
        import requests

        session = FakeSession(exception=requests.Timeout("timed out"))
        with self.assertRaises(bridge.BridgeError) as raised:
            bridge.forward_event(event(), "http://dashboard/ingest", session=session)
        self.assertTrue(raised.exception.retryable)


class SpoolTests(unittest.TestCase):
    def test_spool_survives_restart_and_flushes(self):
        with tempfile.TemporaryDirectory() as directory:
            spool = bridge.DurableSpool(directory, max_events=10)
            spool.store(event())

            restarted = bridge.DurableSpool(directory, max_events=10)
            self.assertEqual(restarted.count(), 1)
            loaded = restarted.load(restarted.pending()[0])
            self.assertEqual(loaded["event_id"], "bridge-event-1")

            down = bridge.DurableSpool(directory, max_events=10)
            deferred = down.flush(
                lambda item: (_ for _ in ()).throw(
                    bridge.BridgeError("down", retryable=True)
                )
            )
            self.assertEqual(deferred, {"delivered": 0, "quarantined": 0, "deferred": 1})
            self.assertEqual(down.count(), 1)

            delivered = []
            stats = down.flush(lambda item: delivered.append(item["event_id"]))
            self.assertEqual(stats["delivered"], 1)
            self.assertEqual(delivered, ["bridge-event-1"])
            self.assertEqual(down.count(), 0)

    def test_spool_is_bounded(self):
        with tempfile.TemporaryDirectory() as directory:
            spool = bridge.DurableSpool(directory, max_events=1)
            spool.store(event(event_id="one"))
            with self.assertRaises(bridge.BridgeError) as raised:
                spool.store(event(event_id="two"))
            self.assertFalse(raised.exception.retryable)

    def test_permanent_rejection_quarantines_without_blocking(self):
        with tempfile.TemporaryDirectory() as directory:
            spool = bridge.DurableSpool(directory, max_events=10)
            spool.store(event(event_id="bad"))
            spool.store(event(event_id="good"))

            def deliver(item):
                if item["event_id"] == "bad":
                    raise bridge.BridgeError("bad", retryable=False, status=400)

            stats = spool.flush(deliver)
            self.assertEqual(stats["quarantined"], 1)
            self.assertEqual(stats["delivered"], 1)
            self.assertEqual(spool.count(), 0)
            self.assertEqual(len(os.listdir(spool.failed_directory)), 1)


class StreamTests(unittest.TestCase):
    def test_api_downtime_spools_and_later_restart_delivers(self):
        with tempfile.TemporaryDirectory() as directory:
            spool = bridge.DurableSpool(directory, max_events=10)

            def down(event, url, timeout):
                raise bridge.BridgeError("connection refused", retryable=True)

            stats = bridge.stream_events(
                [json.dumps(event()) + "\n"],
                "http://dashboard/ingest",
                resolver=lambda pid: "Host Process",
                post=down,
                out=io.StringIO(),
                retries=1,
                sleep=lambda delay: None,
                spool=spool,
            )
            self.assertEqual(stats["delivery_errors"], 1)
            self.assertEqual(stats["spooled"], 1)
            self.assertEqual(spool.count(), 1)

            delivered = []
            flushed = bridge.flush_spool(
                spool,
                "http://dashboard/ingest",
                post=lambda item, url, timeout: delivered.append(item["event_id"]),
                out=io.StringIO(),
            )
            self.assertEqual(flushed["delivered"], 1)
            self.assertEqual(delivered, ["bridge-event-1"])
            self.assertEqual(spool.count(), 0)

    def test_invalid_v1_event_is_not_posted(self):
        posted = []
        bad = event()
        del bad["pid"]
        stats = bridge.stream_events(
            [json.dumps(bad) + "\n"],
            "http://dashboard/ingest",
            post=lambda item, url, timeout: posted.append(item),
            out=io.StringIO(),
        )
        self.assertEqual(stats["schema_errors"], 1)
        self.assertEqual(stats["received"], 0)
        self.assertEqual(posted, [])

    def test_legacy_event_is_still_forwarded(self):
        posted = []
        stats = bridge.stream_events(
            ['{"action":"Keygen Success","algo":"RSA","pid":42}\n'],
            "http://dashboard/ingest",
            resolver=lambda pid: "Host Process",
            post=lambda item, url, timeout: posted.append(item),
            out=io.StringIO(),
        )
        self.assertEqual(stats["delivered"], 1)
        self.assertEqual(posted[0]["container"], "Host Process")


class FakeProcess:
    def __init__(self, lines, return_code):
        self.stdout = iter(lines)
        self.stderr = []
        self.return_code = return_code

    def wait(self):
        return self.return_code

    def terminate(self):
        pass


class ReconnectTests(unittest.TestCase):
    def test_kubectl_stream_is_reconnected_after_exit(self):
        args = bridge.build_parser().parse_args(
            [
                "--no-spool",
                "--reconnect-attempts",
                "1",
                "--reconnect-delay",
                "0",
                "--max-retries",
                "0",
                "--stop-on-clean-exit",
            ]
        )
        processes = [
            FakeProcess([json.dumps(event(event_id="first")) + "\n"], 1),
            FakeProcess([json.dumps(event(event_id="second")) + "\n"], 0),
        ]
        sleeps = []
        posted = []

        def popen(*args, **kwargs):
            return processes.pop(0)

        return_code, stats = bridge.follow_kubectl(
            args,
            {},
            popen=popen,
            sleep=sleeps.append,
            post=lambda item, url, timeout: posted.append(item["event_id"]),
            out=io.StringIO(),
        )
        self.assertEqual(return_code, 0)
        self.assertEqual(stats["delivered"], 2)
        self.assertEqual(stats["reconnects"], 1)
        self.assertEqual(posted, ["first", "second"])
        self.assertEqual(sleeps, [0.0])

    def test_clean_stream_exit_reconnects_by_default(self):
        # kubectl logs -f exits 0 when a DaemonSet pod is replaced. The bridge
        # must reconnect rather than treat that as an operator shutdown.
        args = bridge.build_parser().parse_args(
            [
                "--no-spool",
                "--reconnect-attempts",
                "0",
                "--reconnect-delay",
                "0",
                "--max-retries",
                "0",
            ]
        )
        processes = [
            FakeProcess(
                [json.dumps(event(event_id="before-rollout")) + "\n"], 0
            ),
            FakeProcess([], 1),
        ]
        posted = []

        return_code, stats = bridge.follow_kubectl(
            args,
            {},
            popen=lambda *args, **kwargs: processes.pop(0),
            sleep=lambda delay: None,
            post=lambda item, url, timeout: posted.append(item["event_id"]),
            out=io.StringIO(),
        )

        self.assertEqual(return_code, 1)
        self.assertEqual(posted, ["before-rollout"])
        self.assertEqual(stats["reconnects"], 1)


class ForwardDuplicateTests(unittest.TestCase):
    def test_duplicate_response_is_counted_not_delivered_twice(self):
        stats = bridge.stream_events(
            [json.dumps(event()) + "\n"],
            "http://dashboard/ingest",
            resolver=lambda pid: "Host Process",
            post=lambda item, url, timeout: FakeResponse(
                payload={"status": "success", "duplicate": True}
            ),
            out=io.StringIO(),
        )
        self.assertEqual(stats["delivered"], 1)
        self.assertEqual(stats["duplicates"], 1)


if __name__ == "__main__":
    unittest.main()
