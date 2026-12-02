import io
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import bridge  # noqa: E402


def event(event_id="recovery-event-1", monotonic=123456789, **overrides):
    value = {
        "schema_version": "1.0",
        "event_id": event_id,
        "event_type": 2,
        "action": "Keygen Success",
        "pid": 42,
        "proc": "openssl",
        "cgroup_id": 1234,
        "algo": "RSA",
        "timestamp_monotonic_ns": monotonic,
        "clock_domain": "monotonic",
        "source": "host-core-agent",
        "node": "qfense",
        "agent_instance": "agent-recovery",
    }
    value.update(overrides)
    return value


def log_line(timestamp, payload):
    if isinstance(payload, dict):
        payload = json.dumps(payload)
    return f"{timestamp} {payload}\n"


def pod(name="qfense-agent-1", uid="uid-1", containers=None, node="qfense"):
    return {
        "name": name,
        "uid": uid,
        "namespace": "kube-system",
        "node": node,
        "containers": containers
        or [
            {
                "name": "qfense-agent",
                "container_id": "container-1",
                "restart_count": 0,
                "state": {"running": {}},
            }
        ],
    }


class FakeResponse:
    def __init__(self, payload=None, status_code=200):
        self.status_code = status_code
        self._payload = payload or {"status": "success", "duplicate": False}
        self.text = ""

    def get_json(self, silent=False):
        return self._payload


class FakeProcess:
    def __init__(self, lines, return_code=0, stderr=None):
        self.stdout = iter(lines)
        self.stderr = list(stderr or [])
        self.return_code = return_code
        self.terminated = False

    def poll(self):
        return None

    def wait(self):
        return self.return_code

    def terminate(self):
        self.terminated = True


class FakePopen:
    def __init__(self, processes):
        self.processes = list(processes)
        self.commands = []

    def __call__(self, command, **kwargs):
        self.commands.append(command)
        return self.processes.pop(0)


def args_for(directory, *extra, spool=False):
    argv = [
        "--checkpoint-dir",
        os.path.join(directory, "checkpoints"),
        "--checkpoint-persist-interval",
        "0",
        "--reconnect-delay",
        "0",
        "--reconnect-delay-max",
        "0",
        "--max-retries",
        "0",
        "--http-timeout",
        "0.1",
        "--kubectl-timeout",
        "1",
        "--recovery-timeout",
        "1",
        "--previous-log-attempts",
        "1",
        "--stop-on-clean-exit",
    ]
    if spool:
        argv += ["--spool-dir", os.path.join(directory, "spool")]
    else:
        argv.append("--no-spool")
    argv.extend(extra)
    return bridge.build_parser().parse_args(argv)


def make_worker(
    directory,
    processes,
    *,
    pod_value=None,
    container=None,
    args=None,
    post=None,
    spool=None,
):
    pod_value = pod_value or pod()
    container = container or pod_value["containers"][0]
    args = args or args_for(directory)
    store = bridge.CheckpointStore(args.checkpoint_dir)
    ledger = bridge.RecoveryLedger(
        os.path.join(args.checkpoint_dir, "gaps.jsonl")
    )
    popen = FakePopen(processes)
    posted = []
    worker = bridge.PodLogWorker(
        pod_value,
        container,
        args,
        {},
        spool,
        store,
        ledger,
        out=io.StringIO(),
        popen=popen,
        post=post
        or (lambda item, url, timeout: posted.append(item["event_id"])),
        sleep=lambda delay: None,
    )
    return worker, popen, store, ledger, posted


class TimestampTests(unittest.TestCase):
    def test_parses_nanosecond_rfc3339_and_numeric_offset(self):
        first = bridge.parse_rfc3339_timestamp(
            "2026-11-29T09:30:10.110180009Z"
        )
        second = bridge.parse_rfc3339_timestamp(
            "2026-11-29T11:00:10.110180+01:30"
        )
        self.assertIsNotNone(first)
        self.assertEqual(first, second)
        self.assertEqual(first.microsecond, 110180)

    def test_rejects_malformed_timestamps(self):
        for value in (
            None,
            "",
            "not-a-timestamp",
            "2026-13-01T00:00:00Z",
            "2026-11-29 09:30:10",
            "2026-11-29T09:30:10",
        ):
            self.assertIsNone(bridge.parse_rfc3339_timestamp(value))

    def test_formats_only_rfc3339_for_since_time(self):
        parsed = bridge.parse_rfc3339_timestamp(
            "2026-11-29T09:30:10.987654321Z"
        )
        self.assertEqual(
            bridge.format_rfc3339_timestamp(parsed), "2026-11-29T09:30:10Z"
        )
        self.assertEqual(
            bridge.format_rfc3339_timestamp(parsed, microseconds=True),
            "2026-11-29T09:30:10.987654Z",
        )

    def test_splits_timestamped_malformed_and_bare_json_lines(self):
        payload = json.dumps(event())
        body, timestamp, malformed = bridge.split_kubectl_log_line(
            f"2026-11-29T09:30:10.1Z {payload}\n"
        )
        self.assertEqual(body, payload)
        self.assertIsNotNone(timestamp)
        self.assertFalse(malformed)

        body, timestamp, malformed = bridge.split_kubectl_log_line(
            f"not-a-timestamp {payload}\n"
        )
        self.assertEqual(body, payload)
        self.assertIsNone(timestamp)
        self.assertTrue(malformed)

        body, timestamp, malformed = bridge.split_kubectl_log_line(
            payload + "\n"
        )
        self.assertEqual(body, payload)
        self.assertIsNone(timestamp)
        self.assertFalse(malformed)


class CommandTests(unittest.TestCase):
    def test_since_time_is_omitted_unless_valid(self):
        with tempfile.TemporaryDirectory() as directory:
            args = args_for(directory)
            command = bridge.build_pod_log_command(
                args, "pod-1", "agent", since=None, follow=True
            )
            self.assertFalse(any(item.startswith("--since-time=") for item in command))
            self.assertIn("-f", command)

            since = bridge.parse_rfc3339_timestamp("2026-11-29T09:30:10Z")
            command = bridge.build_pod_log_command(
                args, "pod-1", "agent", since=since, previous=True
            )
            self.assertIn("--since-time=2026-11-29T09:30:10Z", command)
            self.assertIn("--previous", command)
            self.assertNotIn("-f", command)

    def test_naive_since_time_is_rejected(self):
        import datetime

        with tempfile.TemporaryDirectory() as directory:
            args = args_for(directory)
            with self.assertRaises(ValueError):
                bridge.build_pod_log_command(
                    args,
                    "pod-1",
                    "agent",
                    since=datetime.datetime(2026, 11, 29, 9, 30, 10),
                )


class CheckpointTests(unittest.TestCase):
    def test_keys_are_independent_per_pod_and_container_identity(self):
        first = bridge.CheckpointStore.key("uid-1", "agent", "container-1")
        second = bridge.CheckpointStore.key("uid-2", "agent", "container-1")
        third = bridge.CheckpointStore.key("uid-1", "agent", "container-2")
        self.assertEqual(len({first, second, third}), 3)

    def test_checkpoint_round_trip_and_latest_for(self):
        with tempfile.TemporaryDirectory() as directory:
            store = bridge.CheckpointStore(directory)
            first = {
                "key": bridge.CheckpointStore.key("uid-1", "agent", "old"),
                "pod_uid": "uid-1",
                "pod_name": "pod-1",
                "container_name": "agent",
                "container_id": "old",
                "last_kube_timestamp": "2026-11-29T09:30:10Z",
                "created_at": "2026-11-29T09:30:00Z",
                "updated_at": "2026-11-29T09:30:10Z",
            }
            second = dict(first)
            second["key"] = bridge.CheckpointStore.key(
                "uid-1", "agent", "new"
            )
            second["container_id"] = "new"
            second["last_kube_timestamp"] = "2026-11-29T09:30:20Z"
            second["updated_at"] = "2026-11-29T09:30:20Z"
            store.save(first)
            store.save(second)

            loaded = store.load(first["key"])
            self.assertEqual(loaded["container_id"], "old")
            latest = store.latest_for("uid-1", "agent")
            self.assertEqual(latest["container_id"], "new")
            excluded = store.latest_for(
                "uid-1", "agent", exclude_key=second["key"]
            )
            self.assertEqual(excluded["container_id"], "old")


class WorkerStreamTests(unittest.TestCase):
    def test_normal_streaming_persists_checkpoint_and_event_id(self):
        with tempfile.TemporaryDirectory() as directory:
            process = FakeProcess(
                [log_line("2026-11-29T09:30:10.5Z", event())]
            )
            worker, popen, store, _ledger, posted = make_worker(
                directory, [process]
            )
            worker.run()

            self.assertEqual(posted, ["recovery-event-1"])
            checkpoint = store.load(worker.key)
            self.assertEqual(
                checkpoint["last_kube_timestamp"],
                "2026-11-29T09:30:10.500000Z",
            )
            self.assertEqual(checkpoint["last_event_id"], "recovery-event-1")
            self.assertTrue(checkpoint["closed"])
            self.assertEqual(worker.stats["delivered"], 1)

    def _seed_checkpoint(self, directory, timestamp="2026-11-29T09:30:10Z"):
        store = bridge.CheckpointStore(os.path.join(directory, "checkpoints"))
        key = bridge.CheckpointStore.key(
            "uid-1", "qfense-agent", "container-1"
        )
        store.save(
            {
                "key": key,
                "pod_uid": "uid-1",
                "pod_name": "qfense-agent-1",
                "namespace": "kube-system",
                "node": "qfense",
                "container_name": "qfense-agent",
                "container_id": "container-1",
                "container_restart_count": 0,
                "last_kube_timestamp": timestamp,
                "last_event_id": "old",
                "closed": False,
            }
        )
        return store, key

    def test_bridge_restart_uses_checkpoint_overlap_and_counts_replay(self):
        with tempfile.TemporaryDirectory() as directory:
            self._seed_checkpoint(directory)
            process = FakeProcess(
                [
                    log_line(
                        "2026-11-29T09:30:12Z",
                        event(event_id="replayed", monotonic=1),
                    )
                ]
            )
            worker, popen, _store, _ledger, _posted = make_worker(
                directory,
                [process],
                post=lambda item, url, timeout: FakeResponse(
                    payload={"status": "success", "duplicate": True}
                ),
            )
            worker.run()

            self.assertIn(
                "--since-time=2026-11-29T09:30:00Z", popen.commands[0]
            )
            self.assertEqual(worker.stats["replayed"], 1)
            self.assertEqual(worker.stats["duplicates"], 1)

    def test_overlap_window_avoids_false_gap(self):
        with tempfile.TemporaryDirectory() as directory:
            self._seed_checkpoint(directory)
            process = FakeProcess(
                [
                    log_line(
                        "2026-11-29T09:30:15Z",
                        event(event_id="within-overlap", monotonic=1),
                    )
                ]
            )
            worker, _popen, _store, ledger, _posted = make_worker(
                directory,
                [process],
                args=args_for(directory, "--overlap-seconds", "10"),
            )
            worker.run()

            self.assertEqual(ledger.total, 0)
            self.assertEqual(worker.stats["replayed"], 1)

    def test_source_log_gap_is_explicit_when_checkpoint_window_is_missing(self):
        with tempfile.TemporaryDirectory() as directory:
            store = bridge.CheckpointStore(
                os.path.join(directory, "checkpoints")
            )
            key = bridge.CheckpointStore.key(
                "uid-1", "qfense-agent", "container-1"
            )
            store.save(
                {
                    "key": key,
                    "pod_uid": "uid-1",
                    "pod_name": "qfense-agent-1",
                    "namespace": "kube-system",
                    "node": "qfense",
                    "container_name": "qfense-agent",
                    "container_id": "container-1",
                    "last_kube_timestamp": "2026-11-29T09:30:10Z",
                    "closed": False,
                }
            )
            process = FakeProcess(
                [
                    log_line(
                        "2026-11-29T09:40:00Z",
                        event(event_id="after-rotation", monotonic=1),
                    )
                ]
            )
            args = args_for(directory, "--overlap-seconds", "10")
            ledger = bridge.RecoveryLedger(
                os.path.join(directory, "checkpoints", "gaps.jsonl")
            )
            worker = bridge.PodLogWorker(
                pod(),
                pod()["containers"][0],
                args,
                {},
                None,
                store,
                ledger,
                out=io.StringIO(),
                popen=FakePopen([process]),
                post=lambda item, url, timeout: FakeResponse(),
                sleep=lambda delay: None,
            )
            worker.run()

            self.assertEqual(ledger.counts.get("source_log_gap"), 1)
            with open(
                os.path.join(directory, "checkpoints", "gaps.jsonl"),
                encoding="utf-8",
            ) as handle:
                record = json.loads(handle.readline())
            self.assertEqual(record["from_timestamp"], "2026-11-29T09:30:10Z")
            self.assertEqual(record["to_timestamp"], "2026-11-29T09:40:00Z")
            self.assertTrue(record["unrecoverable"])

    def test_malformed_timestamps_are_counted_and_never_checkpointed(self):
        with tempfile.TemporaryDirectory() as directory:
            process = FakeProcess(
                [
                    log_line(
                        "not-a-timestamp",
                        event(event_id="bad-prefix", monotonic=1),
                    ),
                    log_line(
                        "2026-11-29T09:30:20Z",
                        event(event_id="good-line", monotonic=2),
                    ),
                ]
            )
            worker, _popen, store, ledger, posted = make_worker(
                directory, [process]
            )
            worker.run()

            self.assertEqual(posted, ["bad-prefix", "good-line"])
            self.assertEqual(worker.stats["malformed_timestamps"], 1)
            self.assertEqual(
                store.load(worker.key)["last_kube_timestamp"],
                "2026-11-29T09:30:20Z",
            )
            self.assertEqual(ledger.total, 0)

    def test_stream_interruption_reconnects_and_delivers_both_streams(self):
        with tempfile.TemporaryDirectory() as directory:
            processes = [
                FakeProcess(
                    [
                        log_line(
                            "2026-11-29T09:30:10Z",
                            event(event_id="first-stream", monotonic=1),
                        )
                    ],
                    return_code=1,
                    stderr=["connection reset"],
                ),
                FakeProcess(
                    [
                        log_line(
                            "2026-11-29T09:30:12Z",
                            event(event_id="second-stream", monotonic=2),
                        )
                    ],
                    return_code=0,
                ),
            ]
            worker, popen, _store, _ledger, posted = make_worker(
                directory, processes
            )
            worker.run()

            self.assertEqual(posted, ["first-stream", "second-stream"])
            self.assertEqual(worker.stats["reconnects"], 1)
            self.assertEqual(worker.stats["streams"], 2)

    def test_collector_downtime_spools_then_flushes(self):
        with tempfile.TemporaryDirectory() as directory:
            spool = bridge.DurableSpool(
                os.path.join(directory, "spool"), max_events=10
            )
            process = FakeProcess(
                [
                    log_line(
                        "2026-11-29T09:30:10Z",
                        event(event_id="spooled-event", monotonic=1),
                    )
                ]
            )
            worker, _popen, _store, _ledger, _posted = make_worker(
                directory,
                [process],
                spool=spool,
                post=lambda item, url, timeout: (_ for _ in ()).throw(
                    bridge.BridgeError("collector down", retryable=True)
                ),
            )
            worker.run()

            self.assertEqual(spool.count(), 1)
            self.assertEqual(worker.stats["spooled"], 1)
            delivered = []
            flushed = bridge.flush_spool(
                spool,
                "http://dashboard/ingest",
                post=lambda item, url, timeout: delivered.append(
                    item["event_id"]
                ),
                out=io.StringIO(),
            )
            self.assertEqual(flushed["delivered"], 1)
            self.assertEqual(delivered, ["spooled-event"])
            self.assertEqual(spool.count(), 0)

    def test_full_spool_with_unavailable_collector_is_counted_lost(self):
        with tempfile.TemporaryDirectory() as directory:
            spool = bridge.DurableSpool(
                os.path.join(directory, "spool"), max_events=0
            )
            process = FakeProcess(
                [
                    log_line(
                        "2026-11-29T09:30:10Z",
                        event(event_id="lost-event", monotonic=1),
                    )
                ]
            )
            worker, _popen, _store, _ledger, _posted = make_worker(
                directory,
                [process],
                spool=spool,
                post=lambda item, url, timeout: (_ for _ in ()).throw(
                    bridge.BridgeError("collector down", retryable=True)
                ),
            )
            worker.run()

            self.assertEqual(worker.stats["spool_errors"], 1)
            self.assertEqual(worker.stats["lost"], 1)
            self.assertEqual(spool.count(), 0)


class PreviousContainerTests(unittest.TestCase):
    def _seed_previous(self, store, timestamp="2026-11-29T09:30:10Z"):
        key = bridge.CheckpointStore.key("uid-1", "agent", "old-container")
        store.save(
            {
                "key": key,
                "pod_uid": "uid-1",
                "pod_name": "qfense-agent-1",
                "namespace": "kube-system",
                "node": "qfense",
                "container_name": "agent",
                "container_id": "old-container",
                "container_restart_count": 0,
                "last_kube_timestamp": timestamp,
                "closed": False,
            }
        )
        return key

    def test_previous_container_logs_are_replayed_when_available(self):
        with tempfile.TemporaryDirectory() as directory:
            args = args_for(directory)
            store = bridge.CheckpointStore(args.checkpoint_dir)
            previous_key = self._seed_previous(store)
            container = {
                "name": "agent",
                "container_id": "new-container",
                "restart_count": 1,
                "state": {"running": {}},
            }
            processes = [
                FakeProcess(
                    [
                        log_line(
                            "2026-11-29T09:30:11Z",
                            event(event_id="previous-tail", monotonic=1),
                        )
                    ]
                ),
                FakeProcess(
                    [
                        log_line(
                            "2026-11-29T09:30:20Z",
                            event(event_id="current-start", monotonic=2),
                        )
                    ]
                ),
            ]
            popen = FakePopen(processes)
            ledger = bridge.RecoveryLedger(
                os.path.join(directory, "checkpoints", "gaps.jsonl")
            )
            posted = []
            worker = bridge.PodLogWorker(
                pod(containers=[container]),
                container,
                args,
                {},
                None,
                store,
                ledger,
                out=io.StringIO(),
                popen=popen,
                post=lambda item, url, timeout: posted.append(item["event_id"]),
                sleep=lambda delay: None,
            )
            worker.run()

            self.assertIn("--previous", popen.commands[0])
            self.assertIn(
                "--since-time=2026-11-29T09:30:00Z", popen.commands[0]
            )
            self.assertEqual(posted, ["previous-tail", "current-start"])
            previous = store.load(previous_key)
            self.assertTrue(previous["closed"])
            self.assertTrue(previous["previous_logs_recovered"])
            self.assertEqual(ledger.total, 0)

    def test_previous_container_unavailable_is_an_explicit_gap(self):
        with tempfile.TemporaryDirectory() as directory:
            args = args_for(directory)
            store = bridge.CheckpointStore(args.checkpoint_dir)
            self._seed_previous(store)
            container = {
                "name": "agent",
                "container_id": "new-container",
                "restart_count": 1,
                "state": {"running": {}},
            }
            processes = [
                FakeProcess(
                    [],
                    return_code=1,
                    stderr=[
                        'Error from server (BadRequest): previous terminated '
                        'container "agent" not found'
                    ],
                ),
                FakeProcess(
                    [
                        log_line(
                            "2026-11-29T09:30:20Z",
                            event(event_id="current-start", monotonic=2),
                        )
                    ]
                ),
            ]
            ledger = bridge.RecoveryLedger(
                os.path.join(directory, "checkpoints", "gaps.jsonl")
            )
            worker = bridge.PodLogWorker(
                pod(containers=[container]),
                container,
                args,
                {},
                None,
                store,
                ledger,
                out=io.StringIO(),
                popen=FakePopen(processes),
                post=lambda item, url, timeout: FakeResponse(),
                sleep=lambda delay: None,
            )
            worker.run()

            self.assertEqual(
                ledger.counts.get("previous_logs_unavailable"), 1
            )
            self.assertEqual(worker.stats["delivered"], 1)

    def test_pod_deletion_without_final_logs_is_an_explicit_gap(self):
        with tempfile.TemporaryDirectory() as directory:
            args = args_for(directory)
            store = bridge.CheckpointStore(args.checkpoint_dir)
            key = bridge.CheckpointStore.key(
                "uid-1", "qfense-agent", "container-1"
            )
            store.save(
                {
                    "key": key,
                    "pod_uid": "uid-1",
                    "pod_name": "qfense-agent-1",
                    "namespace": "kube-system",
                    "node": "qfense",
                    "container_name": "qfense-agent",
                    "container_id": "container-1",
                    "last_kube_timestamp": "2026-11-29T09:30:10Z",
                    "closed": False,
                }
            )
            # The follow stream ends; the final drain returns NotFound.
            processes = [
                FakeProcess(
                    [],
                    return_code=1,
                    stderr=[
                        'Error from server (NotFound): pods "qfense-agent-1" not found'
                    ],
                ),
                FakeProcess(
                    [],
                    return_code=1,
                    stderr=[
                        'Error from server (NotFound): pods "qfense-agent-1" not found'
                    ],
                ),
            ]
            ledger = bridge.RecoveryLedger(
                os.path.join(directory, "checkpoints", "gaps.jsonl")
            )
            worker = bridge.PodLogWorker(
                pod(),
                pod()["containers"][0],
                args,
                {},
                None,
                store,
                ledger,
                out=io.StringIO(),
                popen=FakePopen(processes),
                post=lambda item, url, timeout: FakeResponse(),
                sleep=lambda delay: None,
            )
            # Simulate the manager observing the pod deletion while the worker
            # is between streams.
            worker.stop_reason = "pod_deleted"
            worker.stop_event.set()
            worker.run()

            self.assertIn(
                "pod_deleted_before_replay", ledger.counts
            )
            self.assertEqual(ledger.unrecoverable_total, 1)


class ContainerReplacementTests(unittest.TestCase):
    def _seed(self, directory, container_id="container-1"):
        store = bridge.CheckpointStore(os.path.join(directory, "checkpoints"))
        key = bridge.CheckpointStore.key(
            "uid-1", "qfense-agent", container_id
        )
        store.save(
            {
                "key": key,
                "pod_uid": "uid-1",
                "pod_name": "qfense-agent-1",
                "namespace": "kube-system",
                "node": "qfense",
                "container_name": "qfense-agent",
                "container_id": container_id,
                "container_restart_count": 0,
                "last_kube_timestamp": "2026-11-29T09:30:10Z",
                "closed": False,
                "tail_recovered": False,
            }
        )
        return store, key

    def _worker(
        self,
        directory,
        processes,
        *,
        container_id="container-1",
        restart_count=0,
        probe=None,
        args=None,
    ):
        args = args or args_for(directory)
        store = bridge.CheckpointStore(args.checkpoint_dir)
        ledger = bridge.RecoveryLedger(
            os.path.join(args.checkpoint_dir, "gaps.jsonl")
        )
        container = {
            "name": "qfense-agent",
            "container_id": container_id,
            "restart_count": restart_count,
            "state": {"running": {}},
        }
        popen = FakePopen(processes)
        posted = []
        worker = bridge.PodLogWorker(
            pod(containers=[container]),
            container,
            args,
            {},
            None,
            store,
            ledger,
            out=io.StringIO(),
            popen=popen,
            post=lambda item, url, timeout: posted.append(item["event_id"]),
            sleep=lambda delay: None,
            probe=probe,
        )
        return worker, popen, store, ledger, posted

    def test_reopening_checkpoint_clears_stale_recovery_markers(self):
        with tempfile.TemporaryDirectory() as directory:
            store, key = self._seed(directory)
            checkpoint = store.load(key)
            checkpoint["tail_recovered"] = True
            checkpoint["closed"] = True
            checkpoint["closed_reason"] = "manager_stopped"
            store.save(checkpoint)

            self._worker(directory, [])

            reopened = store.load(key)
            self.assertFalse(reopened["tail_recovered"])
            self.assertFalse(reopened["closed"])
            self.assertIsNone(reopened["closed_reason"])

    def test_container_replaced_final_drain_uses_previous_logs(self):
        with tempfile.TemporaryDirectory() as directory:
            self._seed(directory)
            process = FakeProcess(
                [
                    log_line(
                        "2026-11-29T09:30:12Z",
                        event(event_id="old-tail", monotonic=1),
                    )
                ]
            )
            worker, popen, store, ledger, posted = self._worker(
                directory, [process]
            )
            worker.stop_reason = "container_replaced"
            worker.stop_event.set()
            worker.run()

            self.assertIn("--previous", popen.commands[-1])
            self.assertEqual(posted, ["old-tail"])
            checkpoint = store.load(worker.key)
            self.assertTrue(checkpoint["tail_recovered"])
            self.assertEqual(checkpoint["closed_reason"], "container_replaced")
            self.assertEqual(ledger.total, 0)

    def test_probe_detects_replacement_before_reconnect(self):
        with tempfile.TemporaryDirectory() as directory:
            processes = [
                FakeProcess(
                    [
                        log_line(
                            "2026-11-29T09:30:10Z",
                            event(event_id="live-tail", monotonic=1),
                        )
                    ],
                    return_code=0,
                ),
                FakeProcess(
                    [
                        log_line(
                            "2026-11-29T09:30:12Z",
                            event(event_id="previous-tail", monotonic=2),
                        )
                    ],
                    return_code=0,
                ),
            ]
            worker, popen, _store, _ledger, posted = self._worker(
                directory,
                processes,
                probe=lambda _uid, _pod, _container: "container-2",
            )
            worker.run()

            self.assertEqual(worker.stats["container_replaced"], 1)
            self.assertEqual(worker.stop_reason, "container_replaced")
            self.assertEqual(posted, ["live-tail", "previous-tail"])
            self.assertNotIn("--previous", popen.commands[0])
            self.assertIn("--previous", popen.commands[1])


class FakeWorker:
    def __init__(
        self,
        pod_value,
        container,
        args,
        env,
        spool,
        checkpoints,
        ledger,
        **kwargs,
    ):
        self.pod = pod_value
        self.pod_uid = pod_value["uid"]
        self.pod_name = pod_value["name"]
        self.container = container
        self.key = bridge.CheckpointStore.key(
            pod_value["uid"],
            container.get("name") or "",
            container.get("container_id") or "",
        )
        self.alive = False
        self.stop_reason = None
        self.stats = {"worker_started": 1, "delivered": 0}
        self._reported = False

    def start(self):
        self.alive = True
        return self

    def is_alive(self):
        return self.alive

    def join(self, timeout=None):
        return None

    def request_stop(self, reason="manager_stopped"):
        self.stop_reason = reason
        self.alive = False

    def report_stats(self):
        if self._reported:
            return {}
        self._reported = True
        return dict(self.stats)


def completed(stdout):
    return subprocess.CompletedProcess(
        args=["kubectl"], returncode=0, stdout=stdout, stderr=""
    )


def pods_json(items):
    return json.dumps({"items": items})


def kube_item(
    name,
    uid,
    containers,
    node="qfense",
    namespace="kube-system",
):
    return {
        "metadata": {"name": name, "uid": uid, "namespace": namespace},
        "spec": {"nodeName": node, "containers": [{"name": c[0]} for c in containers]},
        "status": {
            "phase": "Running",
            "containerStatuses": [
                {
                    "name": c[0],
                    "containerID": c[1],
                    "restartCount": c[2],
                    "state": {"running": {}},
                }
                for c in containers
            ],
        },
    }


class ManagerTests(unittest.TestCase):
    def _manager(self, directory, responses, worker_factory=FakeWorker):
        args = args_for(directory)
        queue = list(responses)

        def runner(*_args, **_kwargs):
            return completed(pods_json(queue.pop(0)))

        manager = bridge.PodStreamManager(
            args,
            {},
            spool=None,
            checkpoints=bridge.CheckpointStore(args.checkpoint_dir),
            ledger=bridge.RecoveryLedger(
                os.path.join(directory, "checkpoints", "gaps.jsonl")
            ),
            out=io.StringIO(),
            runner=runner,
            worker_factory=worker_factory,
        )
        return manager

    def test_list_agent_pods_tracks_multiple_containers_and_skips_waiting(self):
        with tempfile.TemporaryDirectory() as directory:
            args = args_for(directory)
            item = kube_item(
                "pod-1",
                "uid-1",
                [("agent", "containerd://aaa", 0), ("sidecar", "containerd://bbb", 2)],
            )
            item["status"]["containerStatuses"].append(
                {
                    "name": "waiting",
                    "containerID": "",
                    "restartCount": 0,
                    "state": {"waiting": {"reason": "ContainerCreating"}},
                }
            )
            runner = lambda *a, **k: completed(pods_json([item]))
            pods = bridge.list_agent_pods(args, {}, runner=runner)
            self.assertEqual(len(pods), 1)
            self.assertEqual(
                [c["name"] for c in pods[0]["containers"]],
                ["agent", "sidecar"],
            )
            self.assertEqual(pods[0]["uid"], "uid-1")

    def test_multiple_pods_get_independent_workers(self):
        with tempfile.TemporaryDirectory() as directory:
            first = [
                kube_item("pod-a", "uid-a", [("agent", "containerd://a", 0)]),
                kube_item("pod-b", "uid-b", [("agent", "containerd://b", 0)]),
            ]
            manager = self._manager(directory, [first, first])
            desired = manager.discover_once()
            self.assertEqual(len(desired), 2)
            self.assertEqual(len(manager.workers), 2)
            keys = set(manager.workers)
            manager.discover_once()
            self.assertEqual(set(manager.workers), keys)

    def test_pod_recreation_stops_old_uid_and_starts_new_uid(self):
        with tempfile.TemporaryDirectory() as directory:
            old = [kube_item("pod-a", "uid-old", [("agent", "containerd://a", 0)])]
            new = [kube_item("pod-a", "uid-new", [("agent", "containerd://b", 0)])]
            manager = self._manager(directory, [old, new])
            manager.discover_once()
            old_worker = next(iter(manager.workers.values()))
            manager.discover_once()
            self.assertEqual(old_worker.stop_reason, "pod_deleted")
            self.assertEqual(len(manager.workers), 1)
            self.assertNotEqual(next(iter(manager.workers.values())).pod_uid, "uid-old")

    def test_container_restart_stops_old_container_and_starts_new(self):
        with tempfile.TemporaryDirectory() as directory:
            old = [
                kube_item("pod-a", "uid-a", [("agent", "containerd://old", 0)])
            ]
            new = [
                kube_item("pod-a", "uid-a", [("agent", "containerd://new", 1)])
            ]
            manager = self._manager(directory, [old, new])
            manager.discover_once()
            old_worker = next(iter(manager.workers.values()))
            manager.discover_once()
            self.assertEqual(old_worker.stop_reason, "container_replaced")
            self.assertEqual(len(manager.workers), 1)
            self.assertNotEqual(
                next(iter(manager.workers.values())).container["container_id"],
                "containerd://old",
            )


if __name__ == "__main__":
    unittest.main()
