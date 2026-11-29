import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests" / "phase3"))

import evaluate  # noqa: E402


class EvaluationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = evaluate.evaluate_all(repetitions=3, write=False)

    def test_controlled_precision_and_recall(self):
        controlled = self.report["controlled"]
        self.assertEqual(controlled["metrics"]["matching_precision"], 1.0)
        self.assertEqual(controlled["metrics"]["matching_recall"], 1.0)
        self.assertEqual(controlled["metrics"]["false_matches"], 0)
        self.assertEqual(controlled["ground_truth"]["errors"], [])

    def test_controlled_drift_accuracy(self):
        ground_truth = self.report["controlled"]["ground_truth"]
        self.assertEqual(ground_truth["static_drift_accuracy"], 1.0)
        self.assertEqual(ground_truth["runtime_drift_accuracy"], 1.0)
        self.assertEqual(ground_truth["static_drift_checked"], 13)
        self.assertEqual(ground_truth["runtime_drift_checked"], 13)

    def test_all_six_drift_categories_are_exercised(self):
        drift = self.report["controlled"]["summary"]["drift"]
        for category in (
            "STATIC_ONLY",
            "RUNTIME_ONLY",
            "MATCHED",
            "VERSION_MISMATCH",
            "ALGORITHM_MISMATCH",
            "UNRESOLVED",
        ):
            self.assertGreater(drift[category], 0, category)

    def test_controlled_unresolved_rate_and_coverage(self):
        metrics = self.report["controlled"]["metrics"]
        self.assertAlmostEqual(metrics["unresolved_rate"], 7 / 17, places=4)
        coverage = metrics["inventory_coverage"]
        self.assertEqual(coverage["static_components"], 13)
        self.assertEqual(coverage["runtime_observations"], 13)
        self.assertEqual(coverage["static_with_runtime_link"], 8)
        self.assertEqual(coverage["runtime_with_static_link"], 9)
        self.assertEqual(coverage["static_matched_fraction"], 0.6154)
        self.assertEqual(coverage["runtime_matched_fraction"], 0.6923)

    def test_baseline_has_no_false_matches_and_no_coverage(self):
        baseline = self.report["baseline"]
        self.assertIsNone(baseline["metrics"]["matching_precision"])
        self.assertIsNone(baseline["metrics"]["matching_recall"])
        self.assertEqual(baseline["metrics"]["false_matches"], 0)
        self.assertEqual(baseline["metrics"]["unresolved_rate"], 1.0)
        self.assertEqual(
            baseline["metrics"]["inventory_coverage"][
                "static_matched_fraction"
            ],
            0.0,
        )
        self.assertEqual(
            baseline["metrics"]["inventory_coverage"][
                "runtime_matched_fraction"
            ],
            0.0,
        )

    def test_processing_time_is_measured(self):
        for key in ("controlled", "baseline"):
            processing = self.report[key]["processing"]
            self.assertEqual(len(processing["runs"]), 3)
            self.assertGreaterEqual(processing["median_ms"], 0)
            self.assertGreaterEqual(processing["min_ms"], 0)
            self.assertGreaterEqual(processing["max_ms"], processing["min_ms"])

    def test_report_can_be_written_and_read(self):
        import json
        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "metrics.json"
            report = evaluate.evaluate_all(
                repetitions=2, write=True, output=path
            )
            written = json.loads(path.read_text())
            self.assertEqual(
                written["headline"]["controlled_precision"],
                report["headline"]["controlled_precision"],
            )
            self.assertIn("controlled", written)
            self.assertIn("baseline", written)


if __name__ == "__main__":
    unittest.main()
