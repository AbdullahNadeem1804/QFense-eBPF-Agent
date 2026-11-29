import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

import cbom  # noqa: E402
import correlation  # noqa: E402
import jsonschema  # noqa: E402

FIXTURES = pathlib.Path(__file__).resolve().parent / "fixtures"
SCHEMA_PATH = ROOT / "schemas" / "correlation-v1.schema.json"


class OutputContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.controlled = correlation.correlate(
            static_path=FIXTURES / "static_enriched.json",
            runtime_path=FIXTURES / "runtime_controlled.jsonl",
            window_start_ns=1000,
            window_end_ns=2000,
            ground_truth=FIXTURES / "ground_truth_controlled.json",
        )
        cls.baseline = correlation.correlate(
            static_path=FIXTURES / "static_scanner_baseline.json",
            runtime_path=FIXTURES / "runtime_baseline.jsonl",
            ground_truth=FIXTURES / "ground_truth_baseline.json",
        )
        cls.schema = json.loads(SCHEMA_PATH.read_text())

    def test_machine_readable_output_matches_schema(self):
        for result in (self.controlled, self.baseline):
            jsonschema.validate(result, self.schema)

    def test_schema_rejects_unknown_drift_category(self):
        broken = json.loads(json.dumps(self.controlled))
        broken["findings"][0]["drift"] = "PROBABLY_UNUSED"
        with self.assertRaises(jsonschema.ValidationError):
            jsonschema.validate(broken, self.schema)

    def test_cyclonedx_export_is_schema_valid_1_7(self):
        document = correlation.build_cyclonedx(self.controlled)
        self.assertTrue(cbom.validate_cbom(document))
        self.assertEqual(document["specVersion"], "1.7")
        self.assertEqual(
            len(document["components"]),
            len(self.controlled["findings"]),
        )

    def test_cyclonedx_does_not_invent_algorithm_family_for_rsa(self):
        document = correlation.build_cyclonedx(self.controlled)
        for component in document["components"]:
            if component["name"] != "RSA":
                continue
            properties = component["cryptoProperties"]["algorithmProperties"]
            self.assertNotIn("algorithmFamily", properties)
            self.assertEqual(properties["primitive"], "unknown")

    def test_cyclonedx_keeps_unknown_version_out(self):
        document = correlation.build_cyclonedx(self.controlled)
        for component in document["components"]:
            if component.get("name") == "RSA":
                for prop in component["properties"]:
                    if prop["name"] == "qfense:static-version":
                        if prop["value"] == "UNRESOLVED":
                            self.assertNotEqual(component.get("version"), "UNRESOLVED")

    def test_markdown_report_contains_required_caveats(self):
        report = correlation.render_markdown(self.controlled)
        self.assertIn("# QFense static/runtime cryptographic correlation", report)
        self.assertIn("Matching precision", report)
        self.assertIn("does not prove the component is unused", report)
        self.assertIn("does not prove malicious behavior", report)
        self.assertIn("does not infer a version", report)
        self.assertIn("algorithm-name-only overlap", report)

    def test_write_outputs_creates_all_three_artifacts(self):
        with tempfile.TemporaryDirectory() as tmp:
            json_path = pathlib.Path(tmp) / "result.json"
            report_path = pathlib.Path(tmp) / "report.md"
            cdx_path = pathlib.Path(tmp) / "bom.json"
            correlation.write_outputs(
                self.controlled,
                json_path=json_path,
                report_path=report_path,
                cyclonedx_path=cdx_path,
            )
            self.assertTrue(json_path.exists())
            self.assertTrue(report_path.exists())
            self.assertTrue(cdx_path.exists())
            jsonschema.validate(json.loads(json_path.read_text()), self.schema)
            self.assertTrue(
                cbom.validate_cbom(json.loads(cdx_path.read_text()))
            )

    def test_cli_end_to_end(self):
        with tempfile.TemporaryDirectory() as tmp:
            json_path = pathlib.Path(tmp) / "result.json"
            report_path = pathlib.Path(tmp) / "report.md"
            cdx_path = pathlib.Path(tmp) / "bom.json"
            completed = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "correlation.py"),
                    "--static",
                    str(FIXTURES / "static_enriched.json"),
                    "--runtime",
                    str(FIXTURES / "runtime_controlled.jsonl"),
                    "--window-start-ns",
                    "1000",
                    "--window-end-ns",
                    "2000",
                    "--ground-truth",
                    str(FIXTURES / "ground_truth_controlled.json"),
                    "--json",
                    str(json_path),
                    "--report",
                    str(report_path),
                    "--cyclonedx",
                    str(cdx_path),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertIn("matching_precision", completed.stdout)
            self.assertTrue(json_path.exists())
            self.assertTrue(report_path.exists())
            self.assertTrue(cdx_path.exists())
            result = json.loads(json_path.read_text())
            self.assertEqual(result["metrics"]["matching_precision"], 1.0)

    def test_missing_input_is_a_visible_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            completed = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "correlation.py"),
                    "--static",
                    str(FIXTURES / "does-not-exist.json"),
                    "--runtime",
                    str(FIXTURES / "runtime_controlled.jsonl"),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
            )
            self.assertEqual(completed.returncode, 2)
            self.assertIn("correlation error", completed.stderr)


if __name__ == "__main__":
    unittest.main()
