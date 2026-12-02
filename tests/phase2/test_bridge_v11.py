import os
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

_TMP = tempfile.mkdtemp(prefix="qfense-phase2-bridge-")
os.environ.setdefault("QFENSE_DB", os.path.join(_TMP, "bootstrap.db"))

import bridge  # noqa: E402
from qfense_schema import validate_event  # noqa: E402


EVENT = {
    "schema_version": "1.1",
    "event_id": "agent-bridge-100-2-1",
    "event_type": 2,
    "action": "Keygen Success",
    "pid": 2,
    "tgid": 2,
    "tid": 9,
    "proc": "openssl",
    "cgroup_id": 4242,
    "algo": "RSA",
    "timestamp_monotonic_ns": 100,
    "clock_domain": "monotonic",
    "source": "kubernetes-core-agent",
    "node": "qfense",
    "agent_instance": "agent-bridge",
    "process_start_time_ns": 987654321,
    "process_identity": "2:987654321",
    "library_id": 7,
    "library_path": "/usr/lib/x86_64-linux-gnu/libcrypto.so.3",
    "library_dev": 107,
    "library_ino": 575783,
    "container": "aabbccddeeff",
    "container_id": "a" * 64,
    "pod_uid": "11111111-2222-3333-4444-555555555555",
    "namespace": "UNRESOLVED",
    "pod_name": "UNRESOLVED",
}


class BridgeV11Tests(unittest.TestCase):
    def test_loader_container_identity_is_preserved(self):
        enriched = bridge.enrich_event(EVENT)
        self.assertEqual(enriched["container"], "aabbccddeeff")
        self.assertEqual(enriched["container_id"], "a" * 64)
        self.assertEqual(
            enriched["pod_uid"], "11111111-2222-3333-4444-555555555555"
        )

    def test_unresolved_loader_identity_is_not_guessed_from_live_pid(self):
        event = dict(EVENT, container="UNRESOLVED", container_id="UNRESOLVED")
        enriched = bridge.enrich_event(event, resolver=lambda *a, **k: "guessed")
        self.assertEqual(enriched["container"], "UNRESOLVED")
        self.assertEqual(enriched["container_id"], "UNRESOLVED")

    def test_phase2_fields_survive_enrichment_and_validation(self):
        enriched = bridge.enrich_event(EVENT)
        for name in (
            "process_start_time_ns",
            "process_identity",
            "library_id",
            "library_path",
            "library_dev",
            "library_ino",
            "pod_uid",
            "namespace",
            "pod_name",
        ):
            self.assertEqual(enriched[name], EVENT[name])
        self.assertEqual(validate_event(enriched), "1.1")

    def test_shared_inode_events_keep_their_own_process_identity(self):
        other = dict(
            EVENT,
            event_id="agent-bridge-2",
            pid=3,
            tgid=3,
            process_start_time_ns=111111111,
            process_identity="3:111111111",
        )
        first = bridge.enrich_event(EVENT)
        second = bridge.enrich_event(other)
        self.assertEqual(first["library_ino"], second["library_ino"])
        self.assertNotEqual(first["process_identity"], second["process_identity"])


if __name__ == "__main__":
    unittest.main()
