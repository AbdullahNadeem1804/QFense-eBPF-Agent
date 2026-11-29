import json
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import correlation  # noqa: E402

FIXTURES = pathlib.Path(__file__).resolve().parent / "fixtures"


class ControlledCorrelationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = correlation.correlate(
            static_path=FIXTURES / "static_enriched.json",
            runtime_path=FIXTURES / "runtime_controlled.jsonl",
            window_start_ns=1000,
            window_end_ns=2000,
            ground_truth=FIXTURES / "ground_truth_controlled.json",
        )
        cls.static = {
            item["source_ref"]: item for item in cls.result["static_components"]
        }
        cls.runtime = {
            item["observation_ref"]: item
            for item in cls.result["runtime_observations"]
        }
        cls.findings = {
            item["finding_id"]: item for item in cls.result["findings"]
        }

    def finding_for_static(self, reference):
        return next(
            finding
            for finding in self.result["findings"]
            if finding["static_ref"] == reference
        )

    def test_all_expected_static_drifts(self):
        expected = json.loads(
            (FIXTURES / "ground_truth_controlled.json").read_text()
        )["static_drift"]
        actual = {
            reference: self.static[reference]["drift"]
            for reference in expected
        }
        self.assertEqual(actual, expected)

    def test_all_expected_runtime_drifts(self):
        expected = json.loads(
            (FIXTURES / "ground_truth_controlled.json").read_text()
        )["runtime_drift"]
        actual = {
            reference: self.runtime[reference]["drift"]
            for reference in expected
        }
        self.assertEqual(actual, expected)

    def test_matching_precision_and_recall_are_perfect(self):
        metrics = self.result["metrics"]
        self.assertEqual(metrics["matching_precision"], 1.0)
        self.assertEqual(metrics["matching_recall"], 1.0)
        self.assertEqual(metrics["false_matches"], 0)
        self.assertEqual(self.result["ground_truth"]["errors"], [])

    def test_ambiguous_component_names_are_not_matched(self):
        for reference in ("static-rsa-ambig-1", "static-rsa-ambig-2"):
            self.assertEqual(self.static[reference]["drift"], "UNRESOLVED")
            self.assertEqual(self.static[reference]["correlation_refs"], [])
        self.assertEqual(self.runtime["obs-pod-f"]["drift"], "UNRESOLVED")
        self.assertEqual(self.runtime["obs-pod-f"]["correlation_refs"], [])

    def test_static_only_is_scoped_to_the_monitoring_window(self):
        for reference in ("static-ec-pod-b", "static-rsa-pod-k"):
            finding = self.finding_for_static(reference)
            self.assertEqual(finding["drift"], "STATIC_ONLY")
            self.assertIn("does not mean", finding["reason"])
            self.assertIn("unused", finding["reason"])
            self.assertEqual(finding["runtime_refs"], [])
        window = self.result["monitoring_window"]
        self.assertEqual(window["start_ns"], 1000)
        self.assertEqual(window["end_ns"], 2000)
        self.assertEqual(window["source"], "explicit")

    def test_runtime_only_does_not_claim_maliciousness(self):
        finding = next(
            item
            for item in self.result["findings"]
            if item["runtime_refs"] == ["obs-pod-c"]
        )
        self.assertEqual(finding["drift"], "RUNTIME_ONLY")
        self.assertIn("not found", finding["reason"])
        self.assertIn("not mean", finding["reason"])
        self.assertIn("malicious", finding["reason"])

    def test_version_mismatch_requires_two_known_versions(self):
        finding = self.finding_for_static("static-rsa-pod-d")
        self.assertEqual(finding["drift"], "VERSION_MISMATCH")
        self.assertIn("1.1.1", finding["reason"])
        self.assertIn("3.0.2", finding["reason"])
        self.assertEqual(finding["runtime_refs"], ["obs-pod-d"])

    def test_algorithm_mismatch_uses_component_identity(self):
        finding = self.finding_for_static("static-rsa-pod-e")
        self.assertEqual(finding["drift"], "ALGORITHM_MISMATCH")
        self.assertEqual(finding["runtime_refs"], ["obs-pod-e"])
        self.assertIn("RSA", finding["reason"])
        self.assertIn("EC", finding["reason"])

    def test_unknown_version_is_not_invented(self):
        static = self.static["static-rsa-version-unknown"]
        runtime = self.runtime["obs-pod-j"]
        self.assertIsNone(static["version"])
        self.assertIsNone(runtime["library_version"])
        finding = self.finding_for_static("static-rsa-version-unknown")
        self.assertEqual(finding["drift"], "MATCHED")
        self.assertIn("not invented", finding["reason"])

    def test_incomparable_versions_remain_unresolved_but_linked(self):
        finding = self.finding_for_static("static-rsa-incomparable")
        self.assertEqual(finding["drift"], "UNRESOLVED")
        self.assertEqual(finding["runtime_refs"], ["obs-pod-weird"])
        self.assertIn("cannot be compared", finding["reason"])

    def test_one_static_component_links_to_multiple_workloads(self):
        static = self.static["static-rsa-shared-lib"]
        self.assertEqual(static["drift"], "MATCHED")
        self.assertEqual(
            static["correlation_refs"], ["obs-pod-h", "obs-pod-i"]
        )
        finding = self.finding_for_static("static-rsa-shared-lib")
        self.assertEqual(len(finding["links"]), 2)

    def test_container_and_pod_identity_are_exact(self):
        observation = self.runtime["obs-pod-a"]
        self.assertEqual(
            observation["pod_uid"], "11111111-1111-4111-8111-111111111111"
        )
        self.assertEqual(observation["container_id"], "a" * 64)
        self.assertEqual(observation["drift"], "MATCHED")

    def test_host_observation_has_no_container_identity(self):
        observation = self.runtime["obs-host"]
        self.assertIsNone(observation["pod_uid"])
        self.assertIsNone(observation["container_id"])
        self.assertEqual(observation["container"], "Host Process")
        self.assertEqual(observation["drift"], "MATCHED")

    def test_missing_metadata_is_unresolved(self):
        self.assertEqual(self.static["static-rsa-nometa"]["drift"], "UNRESOLVED")
        self.assertEqual(self.runtime["obs-missing-algo"]["drift"], "UNRESOLVED")
        self.assertIsNone(self.runtime["obs-missing-algo"]["algorithm"])

    def test_windowed_runtime_event_is_excluded(self):
        self.assertNotIn("obs-pod-k-outside", self.runtime)
        self.assertEqual(
            self.result["monitoring_window"]["records_excluded"]["before_window"],
            1,
        )

    def test_identity_conflicts_are_not_silently_resolved(self):
        for observation in self.result["runtime_observations"]:
            self.assertFalse(observation["identity_conflict"])
            self.assertFalse(observation["algorithm_conflict"])

    def test_output_is_deterministic(self):
        second = correlation.correlate(
            static_path=FIXTURES / "static_enriched.json",
            runtime_path=FIXTURES / "runtime_controlled.jsonl",
            window_start_ns=1000,
            window_end_ns=2000,
            ground_truth=FIXTURES / "ground_truth_controlled.json",
        )
        first_static = [
            (item["component_id"], item["drift"])
            for item in self.result["static_components"]
        ]
        second_static = [
            (item["component_id"], item["drift"])
            for item in second["static_components"]
        ]
        self.assertEqual(first_static, second_static)
        first_findings = [
            (item["finding_id"], item["drift"], item["runtime_refs"])
            for item in self.result["findings"]
        ]
        second_findings = [
            (item["finding_id"], item["drift"], item["runtime_refs"])
            for item in second["findings"]
        ]
        self.assertEqual(first_findings, second_findings)


class BaselineCorrelationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = correlation.correlate(
            static_path=FIXTURES / "static_scanner_baseline.json",
            runtime_path=FIXTURES / "runtime_baseline.jsonl",
            ground_truth=FIXTURES / "ground_truth_baseline.json",
        )

    def test_current_scanner_output_yields_no_matches(self):
        summary = self.result["summary"]
        self.assertEqual(summary["drift"]["MATCHED"], 0)
        self.assertEqual(summary["drift"]["UNRESOLVED"], 9)
        self.assertEqual(self.result["metrics"]["false_matches"], 0)
        self.assertEqual(self.result["metrics"]["unresolved_rate"], 1.0)

    def test_no_static_component_has_runtime_identity(self):
        for static in self.result["static_components"]:
            self.assertEqual(static["identity_status"], "UNRESOLVED")
            self.assertEqual(static["drift"], "UNRESOLVED")
            self.assertEqual(static["correlation_refs"], [])

    def test_runtime_algorithm_is_not_promoted_to_a_component(self):
        for observation in self.result["runtime_observations"]:
            self.assertEqual(observation["drift"], "UNRESOLVED")
            self.assertEqual(observation["correlation_refs"], [])

    def test_precision_and_recall_are_undefined_without_pairs(self):
        metrics = self.result["metrics"]
        self.assertIsNone(metrics["matching_precision"])
        self.assertIsNone(metrics["matching_recall"])
        self.assertEqual(metrics["false_matches"], 0)
        self.assertEqual(
            metrics["inventory_coverage"]["static_matched_fraction"], 0.0
        )
        self.assertEqual(
            metrics["inventory_coverage"]["runtime_matched_fraction"], 0.0
        )


class NoWindowTests(unittest.TestCase):
    def test_absence_without_a_window_is_not_static_only(self):
        result = correlation.correlate(
            static_path=FIXTURES / "static_enriched.json",
            runtime_records=[],
        )
        for static in result["static_components"]:
            if static["identity_status"] == "RESOLVED":
                self.assertEqual(static["drift"], "UNRESOLVED")
        self.assertEqual(result["monitoring_window"]["source"], "undefined")
        self.assertEqual(result["summary"]["drift"]["STATIC_ONLY"], 0)


if __name__ == "__main__":
    unittest.main()
