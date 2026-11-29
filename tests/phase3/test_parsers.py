import json
import os
import pathlib
import sqlite3
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import correlation  # noqa: E402

FIXTURES = pathlib.Path(__file__).resolve().parent / "fixtures"


class StaticParserTests(unittest.TestCase):
    def test_scanner_output_is_cyclonedx_1_6_without_versions(self):
        components, metadata = correlation.load_static_cbom(
            FIXTURES / "static_scanner_baseline.json"
        )
        self.assertEqual(metadata["spec_version"], "1.6")
        self.assertEqual(len(components), 6)
        self.assertTrue(all(component["version"] is None for component in components))
        self.assertTrue(
            all(
                component["identity_status"] == "UNRESOLVED"
                for component in components
            )
        )
        self.assertEqual(
            [component["algorithm"] for component in components],
            [
                "LEGACY-JAVA-CRYPTO",
                "LEGACY-JAVA-CRYPTO",
                "LEGACY-GO-CRYPTO",
                "RSA",
                "RSA",
                "EC",
            ],
        )

    def test_scanner_components_have_source_occurrences(self):
        components, _ = correlation.load_static_cbom(
            FIXTURES / "static_scanner_baseline.json"
        )
        for component in components:
            self.assertTrue(component["occurrences"])
            occurrence = component["occurrences"][0]
            self.assertIn("services/", occurrence["file"])
            self.assertIn("line", occurrence)

    def test_enriched_parser_reads_optional_identity_and_versions(self):
        components, _ = correlation.load_static_cbom(
            FIXTURES / "static_enriched.json"
        )
        by_ref = {component["source_ref"]: component for component in components}
        self.assertEqual(by_ref["static-rsa-pod-a"]["version"], "3.0.2")
        self.assertEqual(
            by_ref["static-rsa-pod-a"]["identity"]["library_path"],
            "/usr/lib/x86_64-linux-gnu/libcrypto.so.3",
        )
        self.assertEqual(
            by_ref["static-rsa-pod-a"]["identity"]["pod_uid"],
            "11111111-1111-4111-8111-111111111111",
        )
        self.assertEqual(by_ref["static-rsa-pod-a"]["identity_status"], "RESOLVED")
        self.assertIsNone(by_ref["static-rsa-version-unknown"]["version"])
        self.assertEqual(
            by_ref["static-rsa-nometa"]["identity_status"], "UNRESOLVED"
        )

    def test_namespaced_properties_are_supported(self):
        document = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": [
                {
                    "type": "cryptographic-asset",
                    "bom-ref": "namespaced",
                    "name": "RSA",
                    "properties": [
                        {"name": "qfense:library_path", "value": "/opt/lib/libcrypto.so.3"},
                        {"name": "k8s.pod.uid", "value": "pod-uid"},
                        {"name": "container.id", "value": "a" * 64},
                    ],
                }
            ],
        }
        components, _ = correlation.parse_static_cbom(document)
        identity = components[0]["identity"]
        self.assertEqual(identity["library_path"], "/opt/lib/libcrypto.so.3")
        self.assertEqual(identity["pod_uid"], "pod-uid")
        self.assertEqual(identity["container_id"], "a" * 64)

    def test_non_algorithm_assets_are_skipped(self):
        document = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": [
                {"type": "library", "name": "openssl"},
                {
                    "type": "cryptographic-asset",
                    "bom-ref": "cert",
                    "name": "server-cert",
                    "cryptoProperties": {"assetType": "certificate"},
                },
                {
                    "type": "cryptographic-asset",
                    "bom-ref": "algo",
                    "name": "RSA",
                },
            ],
        }
        components, metadata = correlation.parse_static_cbom(document)
        self.assertEqual([item["source_ref"] for item in components], ["algo"])
        self.assertEqual(metadata["components_skipped"], 2)

    def test_unsupported_cyclonedx_version_is_rejected(self):
        with self.assertRaises(correlation.CorrelationError):
            correlation.parse_static_cbom(
                {"bomFormat": "CycloneDX", "specVersion": "9.9", "components": []}
            )


class RuntimeParserTests(unittest.TestCase):
    def test_valid_v11_events_become_observations(self):
        result = correlation.correlate(
            static_path=FIXTURES / "static_scanner_baseline.json",
            runtime_path=FIXTURES / "runtime_baseline.jsonl",
        )
        observations = result["runtime_observations"]
        self.assertEqual(len(observations), 3)
        self.assertEqual(
            {item["library_path"] for item in observations},
            {
                "/lib/x86_64-linux-gnu/libcrypto.so.3",
                "/usr/lib/x86_64-linux-gnu/libcrypto.so.3",
                "/opt/lib/libcrypto.so.3",
            },
        )
        self.assertTrue(all(item["algorithm"] == "RSA" for item in observations))
        self.assertTrue(
            all(item["identity_status"] == "RESOLVED" for item in observations)
        )
        self.assertEqual(result["monitoring_window"]["source"], "observed_events")

    def test_duplicate_events_are_grouped_into_one_observation(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "runtime.jsonl"
            lines = [
                json.loads(line)
                for line in (FIXTURES / "runtime_baseline.jsonl").read_text().splitlines()
            ]
            duplicate = dict(lines[0])
            duplicate["event_id"] = "evt-duplicate"
            duplicate["action"] = "Keygen Started"
            duplicate["event_type"] = 1
            path.write_text(
                "\n".join(json.dumps(item) for item in [lines[0], duplicate]) + "\n"
            )
            result = correlation.correlate(
                static_path=FIXTURES / "static_scanner_baseline.json",
                runtime_path=path,
                actions=("Keygen Success", "Keygen Started"),
            )
        self.assertEqual(len(result["runtime_observations"]), 1)
        observation = result["runtime_observations"][0]
        self.assertEqual(observation["operation_count"], 2)
        self.assertEqual(
            set(observation["actions"]), {"Keygen Success", "Keygen Started"}
        )
        self.assertEqual(
            set(observation["event_ids"]), {"evt-baseline-host", "evt-duplicate"}
        )

    def test_explicit_window_excludes_outside_event(self):
        result = correlation.correlate(
            static_path=FIXTURES / "static_enriched.json",
            runtime_path=FIXTURES / "runtime_controlled.jsonl",
            window_start_ns=1000,
            window_end_ns=2000,
        )
        refs = {
            item["observation_ref"] for item in result["runtime_observations"]
        }
        self.assertNotIn("obs-pod-k-outside", refs)
        self.assertEqual(
            result["monitoring_window"]["records_excluded"]["before_window"], 1
        )
        self.assertEqual(result["monitoring_window"]["source"], "explicit")

    def test_sqlite_runtime_source_is_supported(self):
        with tempfile.TemporaryDirectory() as tmp:
            database = pathlib.Path(tmp) / "qfense.db"
            connection = sqlite3.connect(database)
            connection.execute(
                """
                CREATE TABLE events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    action TEXT, algorithm TEXT, container_id TEXT,
                    container_full_id TEXT, pod_uid TEXT, library_path TEXT,
                    library_dev INTEGER, library_ino INTEGER,
                    process_identity TEXT, pid INTEGER, tgid INTEGER,
                    process_start_time_ns INTEGER, event_id TEXT,
                    timestamp_monotonic_ns INTEGER, source TEXT, node TEXT,
                    agent_instance TEXT, namespace TEXT, pod_name TEXT
                )
                """
            )
            connection.execute(
                """
                INSERT INTO events (
                    action, algorithm, container_id, container_full_id,
                    pod_uid, library_path, library_dev, library_ino,
                    process_identity, pid, tgid, process_start_time_ns,
                    event_id, timestamp_monotonic_ns, source, node,
                    agent_instance, namespace, pod_name
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    "Keygen Success",
                    "RSA",
                    "a" * 12,
                    "a" * 64,
                    "11111111-1111-4111-8111-111111111111",
                    "/usr/lib/x86_64-linux-gnu/libcrypto.so.3",
                    110,
                    575783,
                    "1000:111111111",
                    1000,
                    1000,
                    111111111,
                    "evt-db",
                    1000,
                    "kubernetes-core-agent",
                    "qfense",
                    "phase3",
                    "UNRESOLVED",
                    "UNRESOLVED",
                ),
            )
            connection.commit()
            connection.close()
            result = correlation.correlate(
                static_path=FIXTURES / "static_enriched.json",
                runtime_path=database,
            )
        self.assertEqual(len(result["runtime_observations"]), 1)
        observation = result["runtime_observations"][0]
        self.assertEqual(observation["observation_ref"], "obs-" + observation["observation_id"].split("-", 1)[1][:12])
        self.assertEqual(observation["container_id"], "a" * 64)
        self.assertEqual(observation["container"], "a" * 12)
        self.assertEqual(observation["event_ids"], ["evt-db"])
        self.assertEqual(observation["drift"], "MATCHED")

    def test_legacy_event_without_schema_version_is_accepted(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "legacy.jsonl"
            path.write_text(
                json.dumps(
                    {
                        "event_id": "legacy-1",
                        "event_type": 2,
                        "action": "Keygen Success",
                        "pid": 42,
                        "proc": "openssl",
                        "algo": "RSA",
                        "timestamp_monotonic_ns": 10,
                    }
                )
                + "\n"
            )
            result = correlation.correlate(
                static_path=FIXTURES / "static_scanner_baseline.json",
                runtime_path=path,
            )
        self.assertEqual(len(result["runtime_observations"]), 1)
        self.assertEqual(result["runtime_observations"][0]["algorithm"], "RSA")


if __name__ == "__main__":
    unittest.main()
