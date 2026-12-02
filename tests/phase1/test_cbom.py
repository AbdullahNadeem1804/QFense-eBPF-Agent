import copy
import json
import os
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

_TMP = tempfile.mkdtemp(prefix="qfense-phase1-cbom-")
os.environ["QFENSE_DB"] = os.path.join(_TMP, "bootstrap.db")

import cbom  # noqa: E402
import jsonschema  # noqa: E402
import web_dashboard as wd  # noqa: E402


def row(row_id, pid, container, algorithm):
    return {
        "id": row_id,
        "pid": pid,
        "container_id": container,
        "algorithm": algorithm,
        "event_id": f"event-{row_id}",
        "source": "host-core-agent",
    }


class CbomTests(unittest.TestCase):
    def test_generated_bom_validates_against_official_1_7_schema(self):
        document = cbom.build_cbom(
            [
                row(1, 42, "Host Process", "RSA"),
                row(2, 43, "abc123", "ML-KEM"),
                row(3, 44, "def456", "Unknown"),
            ]
        )
        self.assertTrue(cbom.validate_cbom(document))
        self.assertEqual(document["bomFormat"], "CycloneDX")
        self.assertEqual(document["specVersion"], "1.7")

    def test_generic_rsa_is_not_mapped_to_an_invented_scheme(self):
        document = cbom.build_cbom([row(1, 42, "Host Process", "RSA")])
        properties = document["components"][0]["cryptoProperties"]["algorithmProperties"]
        self.assertNotIn("algorithmFamily", properties)
        self.assertEqual(properties["primitive"], "unknown")
        self.assertIn("not inferred", document["components"][0]["description"])
        self.assertTrue(cbom.validate_cbom(document))

    def test_exact_observed_family_is_preserved(self):
        document = cbom.build_cbom([row(1, 42, "Host Process", "ML-KEM")])
        properties = document["components"][0]["cryptoProperties"]["algorithmProperties"]
        self.assertEqual(properties["algorithmFamily"], "ML-KEM")
        self.assertEqual(properties["primitive"], "kem")
        self.assertTrue(cbom.validate_cbom(document))

    def test_validator_rejects_the_phase0_rsa_family_defect(self):
        document = cbom.build_cbom([row(1, 42, "Host Process", "RSA")])
        broken = copy.deepcopy(document)
        broken["components"][0]["cryptoProperties"]["algorithmProperties"][
            "algorithmFamily"
        ] = "RSA"
        with self.assertRaises(jsonschema.ValidationError):
            cbom.validate_cbom(broken)

    def test_export_route_returns_schema_valid_bom(self):
        tmp = tempfile.mkdtemp(prefix="qfense-phase1-cbom-api-")
        wd.DB_FILE = os.path.join(tmp, "qfense.db")
        wd.init_db()
        client = wd.app.test_client()
        response = client.post(
            "/api/v1/ingest",
            json={
                "schema_version": "1.0",
                "event_id": "cbom-event-1",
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
                "agent_instance": "agent-cbom",
                "container": "Host Process",
            },
        )
        self.assertEqual(response.status_code, 200)

        exported = client.get("/export-cbom")
        self.assertEqual(exported.status_code, 200, exported.get_data(as_text=True))
        document = json.loads(exported.get_data(as_text=True))
        self.assertTrue(cbom.validate_cbom(document))
        self.assertEqual(len(document["components"]), 1)
        self.assertEqual(document["components"][0]["type"], "cryptographic-asset")


if __name__ == "__main__":
    unittest.main()
