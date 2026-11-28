import io
import json
import os
import pathlib
import sys
import tempfile
import threading
import time
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import bridge  # noqa: E402


CONTAINER_ID = "c" * 64


def event(**overrides):
    value = {
        "schema_version": "1.0",
        "event_id": "attribution-event-1",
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
        "agent_instance": "agent-attribution",
    }
    value.update(overrides)
    return value


def make_dir(root, *parts):
    path = os.path.join(root, *parts)
    os.makedirs(path, exist_ok=True)
    return path


class EventTimeAttributionTests(unittest.TestCase):
    def test_event_cgroup_id_resolves_container_after_process_exit(self):
        with tempfile.TemporaryDirectory() as cgroup_root:
            path = make_dir(
                cgroup_root,
                "kubepods.slice",
                "kubepods-besteffort.slice",
                "kubepods-besteffort-pod123.slice",
                f"cri-containerd-{CONTAINER_ID}.scope",
            )
            cgroup_id = os.stat(path).st_ino
            # The PID does not exist in this fake /proc: the event-time ID must
            # still attribute the event.
            with tempfile.TemporaryDirectory() as proc_root:
                resolved = bridge.resolve_container_id(
                    999999,
                    proc_root=proc_root,
                    cgroup_id=cgroup_id,
                    cgroup_root=cgroup_root,
                )
        self.assertEqual(resolved, CONTAINER_ID[:12])

    def test_event_cgroup_id_resolves_host_process(self):
        with tempfile.TemporaryDirectory() as cgroup_root:
            path = make_dir(
                cgroup_root,
                "system.slice",
                "ssh.service",
            )
            cgroup_id = os.stat(path).st_ino
            resolved = bridge.resolve_container_id(
                999999,
                cgroup_id=cgroup_id,
                cgroup_root=cgroup_root,
            )
        self.assertEqual(resolved, "Host Process")

    def test_deleted_event_cgroup_does_not_fall_back_to_a_live_pid(self):
        with tempfile.TemporaryDirectory() as cgroup_root:
            with tempfile.TemporaryDirectory() as proc_root:
                pid_dir = make_dir(proc_root, "42")
                with open(
                    os.path.join(pid_dir, "cgroup"), "w", encoding="utf-8"
                ) as handle:
                    handle.write(
                        f"0::/kubepods.slice/cri-containerd-{CONTAINER_ID}.scope\n"
                    )
                resolved = bridge.resolve_container_id(
                    42,
                    proc_root=proc_root,
                    cgroup_id=10**18,
                    cgroup_root=cgroup_root,
                )
        self.assertEqual(resolved, "UNRESOLVED")

    def test_unknown_cgroup_is_unresolved(self):
        with tempfile.TemporaryDirectory() as cgroup_root:
            path = make_dir(cgroup_root, "custom", "unknown")
            cgroup_id = os.stat(path).st_ino
            resolved = bridge.resolve_container_id(
                999999,
                cgroup_id=cgroup_id,
                cgroup_root=cgroup_root,
            )
        self.assertEqual(resolved, "UNRESOLVED")

    def test_malformed_event_cgroup_id_is_unresolved(self):
        with tempfile.TemporaryDirectory() as proc_root:
            pid_dir = make_dir(proc_root, "42")
            with open(os.path.join(pid_dir, "cgroup"), "w", encoding="utf-8") as handle:
                handle.write(f"0::/kubepods.slice/cri-containerd-{CONTAINER_ID}.scope\n")
            resolved = bridge.resolve_container_id(
                42,
                proc_root=proc_root,
                cgroup_id="not-a-cgroup-id",
            )
        self.assertEqual(resolved, "UNRESOLVED")

    def test_enrich_event_uses_the_event_cgroup_id(self):
        with tempfile.TemporaryDirectory() as cgroup_root:
            path = make_dir(
                cgroup_root,
                "kubepods.slice",
                f"cri-containerd-{CONTAINER_ID}.scope",
            )
            cgroup_id = os.stat(path).st_ino

            def resolver(pid, cgroup_id=None):
                return bridge.resolve_container_id(
                    pid,
                    cgroup_id=cgroup_id,
                    cgroup_root=cgroup_root,
                )

            enriched = bridge.enrich_event(
                event(cgroup_id=cgroup_id), resolver=resolver
            )
        self.assertEqual(enriched["container"], CONTAINER_ID[:12])
        self.assertEqual(enriched["cgroup_id"], cgroup_id)


class FakeProcess:
    def __init__(self, lines, return_code):
        self.stdout = iter(lines)
        self.stderr = []
        self.return_code = return_code
        self.terminated = False

    def wait(self):
        return self.return_code

    def terminate(self):
        self.terminated = True


class ReconnectBudgetTests(unittest.TestCase):
    def _args(self, attempts):
        return bridge.build_parser().parse_args(
            [
                "--no-spool",
                "--reconnect-attempts",
                str(attempts),
                "--reconnect-delay",
                "0",
                "--max-retries",
                "0",
                "--stop-on-clean-exit",
            ]
        )

    def test_reconnect_budget_resets_after_each_successful_stream(self):
        args = self._args(1)
        processes = [
            FakeProcess([json.dumps(event(event_id="e1")) + "\n"], 1),
            FakeProcess([json.dumps(event(event_id="e2")) + "\n"], 1),
            FakeProcess([json.dumps(event(event_id="e3")) + "\n"], 0),
        ]
        sleeps = []
        posted = []

        return_code, stats = bridge.follow_kubectl(
            args,
            {},
            popen=lambda *a, **k: processes.pop(0),
            sleep=sleeps.append,
            post=lambda item, url, timeout: posted.append(item["event_id"]),
            out=io.StringIO(),
        )

        self.assertEqual(return_code, 0)
        self.assertEqual(posted, ["e1", "e2", "e3"])
        self.assertEqual(stats["reconnects"], 2)
        self.assertEqual(sleeps, [0.0, 0.0])

    def test_consecutive_failures_still_exhaust_the_budget(self):
        args = self._args(1)
        processes = [FakeProcess([], 1), FakeProcess([], 1)]

        return_code, stats = bridge.follow_kubectl(
            args,
            {},
            popen=lambda *a, **k: processes.pop(0),
            sleep=lambda delay: None,
            post=lambda item, url, timeout: None,
            out=io.StringIO(),
        )

        self.assertEqual(return_code, 1)
        self.assertEqual(stats["reconnects"], 1)
        self.assertEqual(stats["received"], 0)

    def test_operator_interrupt_stops_gracefully(self):
        args = self._args(3)
        process = FakeProcess([], 0)

        def consume(*args, **kwargs):
            raise KeyboardInterrupt

        return_code, stats = bridge.follow_kubectl(
            args,
            {},
            popen=lambda *a, **k: process,
            consume=consume,
            sleep=lambda delay: None,
            post=lambda item, url, timeout: None,
            out=io.StringIO(),
        )

        self.assertEqual(return_code, 0)
        self.assertTrue(process.terminated)
        self.assertEqual(stats["delivered"], 0)


class SpoolRecoveryTests(unittest.TestCase):
    def test_store_is_atomic_and_leaves_no_temporary_file(self):
        with tempfile.TemporaryDirectory() as directory:
            spool = bridge.DurableSpool(directory)
            path = spool.store(event())
            names = os.listdir(directory)
            self.assertEqual([name for name in names if name.endswith(".json")], [os.path.basename(path)])
            self.assertFalse(any(name.endswith(".tmp") for name in names))
            self.assertEqual(spool.load(path)["event_id"], "attribution-event-1")

    def test_unreadable_spooled_event_is_quarantined(self):
        with tempfile.TemporaryDirectory() as directory:
            spool = bridge.DurableSpool(directory)
            bad = os.path.join(directory, "event-bad.json")
            with open(bad, "w", encoding="utf-8") as handle:
                handle.write("{not-json\n")
            stats = bridge.flush_spool(
                spool,
                "http://dashboard/ingest",
                post=lambda item, url, timeout: None,
                out=io.StringIO(),
            )
            self.assertEqual(stats["quarantined"], 1)
            self.assertEqual(spool.count(), 0)
            self.assertEqual(len(os.listdir(spool.failed_directory)), 1)

    def test_concurrent_flushes_deliver_each_event_once(self):
        with tempfile.TemporaryDirectory() as directory:
            spool = bridge.DurableSpool(directory)
            spool.store(event())
            delivered = []
            results = []

            def flush():
                results.append(
                    spool.flush(lambda item: delivered.append(item["event_id"]))
                )

            threads = [threading.Thread(target=flush) for _ in range(4)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()

            self.assertEqual(delivered, ["attribution-event-1"])
            self.assertEqual(sum(item["delivered"] for item in results), 1)

    def test_periodic_flusher_runs_while_streaming(self):
        calls = []

        def flush():
            calls.append(time.monotonic())
            return {"delivered": 0, "quarantined": 0, "deferred": 0}

        flusher = bridge.SpoolFlusher(flush, 0.01, out=io.StringIO())
        flusher.start()
        deadline = time.monotonic() + 1.0
        while not calls and time.monotonic() < deadline:
            time.sleep(0.005)
        flusher.stop()

        self.assertGreaterEqual(len(calls), 1)
        self.assertGreaterEqual(flusher.totals["runs"], 1)

    def test_follow_kubectl_periodically_flushes_a_new_spooled_event(self):
        with tempfile.TemporaryDirectory() as directory:
            args = bridge.build_parser().parse_args(
                [
                    "--spool-dir",
                    directory,
                    "--spool-flush-interval",
                    "0.05",
                    "--reconnect-attempts",
                    "0",
                    "--reconnect-delay",
                    "0",
                    "--max-retries",
                    "0",
                    "--stop-on-clean-exit",
                ]
            )
            process = FakeProcess([], 0)
            posted = []

            def consume(stream, url, **kwargs):
                spool = kwargs["spool"]
                spool.store(event(event_id="periodic-event"))
                deadline = time.monotonic() + 2.0
                while spool.count() and time.monotonic() < deadline:
                    time.sleep(0.01)
                return {"received": 0}

            return_code, stats = bridge.follow_kubectl(
                args,
                {},
                popen=lambda *a, **k: process,
                consume=consume,
                sleep=lambda delay: None,
                post=lambda item, url, timeout: posted.append(item["event_id"]),
                out=io.StringIO(),
            )

        self.assertEqual(return_code, 0)
        self.assertEqual(posted, ["periodic-event"])
        self.assertGreaterEqual(stats["spool_flush_delivered"], 1)


if __name__ == "__main__":
    unittest.main()
