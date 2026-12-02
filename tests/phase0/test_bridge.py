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


class ResolveContainerIdTests(unittest.TestCase):
    def _write_cgroup(self, proc_root, pid, text):
        directory = os.path.join(proc_root, str(pid))
        os.makedirs(directory)
        with open(os.path.join(directory, "cgroup"), "w", encoding="utf-8") as handle:
            handle.write(text)

    def test_docker_cgroup_id_is_shortened(self):
        container_id = "a" * 64
        with tempfile.TemporaryDirectory() as proc_root:
            self._write_cgroup(
                proc_root,
                101,
                f"12:pids:/docker/{container_id}\n",
            )
            self.assertEqual(
                bridge.resolve_container_id(101, proc_root=proc_root),
                container_id[:12],
            )

    def test_kubernetes_cgroup_v2_id_is_shortened(self):
        container_id = "b" * 64
        with tempfile.TemporaryDirectory() as proc_root:
            self._write_cgroup(
                proc_root,
                102,
                "0::/kubepods.slice/kubepods-burstable.slice/"
                "kubepods-burstable-pod123.slice/"
                f"cri-containerd-{container_id}.scope\n",
            )
            self.assertEqual(
                bridge.resolve_container_id(102, proc_root=proc_root),
                container_id[:12],
            )

    def test_host_systemd_slice_is_host_process(self):
        with tempfile.TemporaryDirectory() as proc_root:
            self._write_cgroup(
                proc_root,
                103,
                "0::/user.slice/user-1000.slice/session-2.scope\n",
            )
            self.assertEqual(
                bridge.resolve_container_id(103, proc_root=proc_root),
                "Host Process",
            )

    def test_container_cgroup_without_parsable_id_is_unresolved(self):
        with tempfile.TemporaryDirectory() as proc_root:
            self._write_cgroup(
                proc_root,
                104,
                "0::/kubepods.slice/some-unknown-runtime.scope\n",
            )
            self.assertEqual(
                bridge.resolve_container_id(104, proc_root=proc_root),
                "UNRESOLVED",
            )

    def test_unknown_cgroup_is_not_guessed_as_host(self):
        with tempfile.TemporaryDirectory() as proc_root:
            self._write_cgroup(proc_root, 105, "0::/custom/unknown\n")
            self.assertEqual(
                bridge.resolve_container_id(105, proc_root=proc_root),
                "UNRESOLVED",
            )

    def test_missing_process_is_unresolved(self):
        with tempfile.TemporaryDirectory() as proc_root:
            self.assertEqual(
                bridge.resolve_container_id(999999, proc_root=proc_root),
                "UNRESOLVED",
            )

    def test_invalid_pid_is_unresolved(self):
        self.assertEqual(bridge.resolve_container_id("not-a-pid"), "UNRESOLVED")
        self.assertEqual(bridge.resolve_container_id(None), "UNRESOLVED")


class EventParsingTests(unittest.TestCase):
    def test_json_object_is_accepted(self):
        self.assertEqual(bridge.parse_event_line('{"pid": 1}'), {"pid": 1})

    def test_json_array_is_rejected(self):
        self.assertIsNone(bridge.parse_event_line("[1, 2]"))

    def test_malformed_json_is_rejected(self):
        self.assertIsNone(bridge.parse_event_line('{"pid":'))

    def test_startup_banner_is_ignored(self):
        self.assertIsNone(bridge.parse_event_line("[*] Agent running"))

    def test_event_id_is_preserved_and_container_is_added(self):
        event = {
            "event_id": "agent-1-2-3",
            "timestamp_monotonic_ns": 123,
            "clock_domain": "monotonic",
            "source": "host-core-agent",
            "node": "qfense",
            "agent_instance": "agent-1",
            "pid": 42,
            "action": "Keygen Success",
            "algo": "RSA",
        }
        enriched = bridge.enrich_event(
            event, source="kubernetes-core-agent", resolver=lambda pid: "Host Process"
        )
        self.assertEqual(enriched["event_id"], "agent-1-2-3")
        self.assertEqual(enriched["source"], "host-core-agent")
        self.assertEqual(enriched["container"], "Host Process")

    def test_missing_source_uses_bridge_fallback(self):
        enriched = bridge.enrich_event(
            {"pid": 42}, source="kubernetes-core-agent", resolver=lambda pid: "UNRESOLVED"
        )
        self.assertEqual(enriched["source"], "kubernetes-core-agent")


class StreamTests(unittest.TestCase):
    def test_events_are_posted_and_garbage_is_ignored(self):
        posted = []

        def fake_post(event, url, timeout):
            posted.append((event, url, timeout))

        lines = [
            "[*] Agent running\n",
            '{"event_id":"e1","pid":1,"action":"Context Created","algo":"RSA"}\n',
            "not json\n",
        ]
        stats = bridge.stream_events(
            lines,
            "http://dashboard/ingest",
            source="host-core-agent",
            resolver=lambda pid: "Host Process",
            post=fake_post,
            out=io.StringIO(),
        )
        self.assertEqual(stats["received"], 1)
        self.assertEqual(stats["delivered"], 1)
        self.assertEqual(stats["delivery_errors"], 0)
        self.assertEqual(posted[0][0]["event_id"], "e1")
        self.assertEqual(posted[0][0]["container"], "Host Process")

    def test_delivery_failure_is_counted_and_reported(self):
        def failing_post(event, url, timeout):
            raise bridge.BridgeError("dashboard down")

        output = io.StringIO()
        stats = bridge.stream_events(
            ['{"event_id":"e2","pid":1}\n'],
            "http://dashboard/ingest",
            resolver=lambda pid: "UNRESOLVED",
            post=failing_post,
            out=output,
        )
        self.assertEqual(stats["received"], 1)
        self.assertEqual(stats["delivered"], 0)
        self.assertEqual(stats["delivery_errors"], 1)
        self.assertIn("Delivery failed for event_id=e2", output.getvalue())

    def test_malformed_json_is_counted(self):
        stats = bridge.stream_events(
            ['{"broken":\n'],
            "http://dashboard/ingest",
            post=lambda event, url, timeout: None,
            out=io.StringIO(),
        )
        self.assertEqual(stats["parse_errors"], 1)
        self.assertEqual(stats["delivered"], 0)


class ArgumentTests(unittest.TestCase):
    def test_defaults_match_existing_behavior(self):
        args = bridge.build_parser().parse_args([])
        self.assertEqual(args.namespace, "kube-system")
        self.assertEqual(args.selector, "app=qfense-agent")
        self.assertEqual(args.dashboard_url, "http://localhost:5000/api/v1/ingest")
        self.assertEqual(args.source, "kubernetes-core-agent")
        self.assertFalse(hasattr(args, "kubeconfig") and args.kubeconfig)

    def test_kubeconfig_and_replay_arguments(self):
        args = bridge.build_parser().parse_args(
            [
                "--kubeconfig",
                "/tmp/kubeconfig",
                "--log-file",
                "/tmp/events.jsonl",
                "--source",
                "host-core-agent",
            ]
        )
        self.assertEqual(args.kubeconfig, "/tmp/kubeconfig")
        self.assertEqual(args.log_file, "/tmp/events.jsonl")
        self.assertEqual(args.source, "host-core-agent")


if __name__ == "__main__":
    unittest.main()
