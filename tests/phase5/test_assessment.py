"""Assessment tests for every Phase 5 required case."""

import unittest

from helpers import clone, event, sequence

import risk_engine
from risk_engine.normalize import ACTION_SUCCESS


class AssessmentCaseTests(unittest.TestCase):
    def assess(self, events, parameters=None):
        assessment = risk_engine.assess_events(events, parameters=parameters)
        risk_engine.validate_assessment(assessment)
        return assessment

    def assert_rule(self, assessment, rule_id, severity):
        self.assertEqual(assessment["rules"][0]["id"], rule_id)
        self.assertEqual(assessment["severity"], severity)

    def test_rsa_context_creation(self):
        assessment = self.assess(event("Context Created", "RSA"))
        self.assert_rule(assessment, "QF-R5-001", "INFO")
        self.assertEqual(assessment["operation"]["type"], "algorithm_context")
        self.assertIsNone(assessment["operation"]["success"])
        self.assertEqual(assessment["observed_event"]["action"], "Context Created")
        self.assertFalse(assessment["key_parameters"]["observed"])
        self.assertIn(
            "does not show that key material was generated",
            assessment["explanation"],
        )
        self.assertEqual(assessment["recommendation"]["priority"], "none")

    def test_rsa_key_generation_initiation(self):
        assessment = self.assess(
            [event("Context Created", "RSA"), event("Keygen Started", "RSA")]
        )
        self.assert_rule(assessment, "QF-R5-002", "MEDIUM")
        self.assertFalse(assessment["observed_event"]["sequence_complete"])
        self.assertIn(
            "keygen_outcome",
            assessment["observed_event"]["missing_sequence_steps"],
        )
        self.assertIsNone(assessment["operation"]["success"])
        self.assertIn("may or may not exist", assessment["explanation"])
        self.assertIn(
            "lifecycle steps not observed",
            " ".join(assessment["unknowns"]),
        )
        self.assertLessEqual(assessment["confidence"]["label"], "medium")

    def test_rsa_key_generation_success(self):
        assessment = self.assess(sequence("RSA"))
        self.assert_rule(assessment, "QF-R5-004", "HIGH")
        self.assertTrue(assessment["operation"]["success"])
        self.assertEqual(assessment["algorithm"]["family"], "RSA")
        self.assertEqual(
            assessment["algorithm"]["quantum_exposure"], "shor-vulnerable"
        )
        self.assertIn("algorithm-level quantum exposure", assessment["explanation"])
        self.assertIn("does not establish the key size", assessment["explanation"])
        self.assertIn("HIGH", assessment["severity_reason"])
        self.assertIn("modulus_bits", assessment["key_parameters"]["unobserved"])
        self.assertTrue(assessment["evidence_refs"])

    def test_generic_rsa_does_not_infer_a_scheme(self):
        assessment = self.assess(sequence("RSA"))
        self.assertIsNone(assessment["algorithm"]["declared_scheme"])
        self.assertNotIn("OAEP", assessment["explanation"])
        self.assertNotIn("PSS", assessment["explanation"])
        self.assertNotIn("PKCS", assessment["explanation"])

    def test_ecc_operations(self):
        for algo in ("EC", "EC-P256", "X25519", "Ed25519"):
            assessment = self.assess(sequence(algo))
            self.assert_rule(assessment, "QF-R5-004", "HIGH")
            self.assertEqual(
                assessment["algorithm"]["quantum_exposure"], "shor-vulnerable"
            )
            self.assertTrue(
                assessment["recommendation"]["migration_targets"],
                msg=f"{algo} should have a post-quantum migration target",
            )
        xdh = self.assess(sequence("X25519"))
        usages = {
            target["usage"]
            for target in xdh["recommendation"]["migration_targets"]
        }
        self.assertEqual(usages, {"key_establishment"})

    def test_ml_kem_observations(self):
        context = self.assess(event("Context Created", "ML-KEM-768"))
        self.assert_rule(context, "QF-R5-001", "INFO")
        assessment = self.assess(sequence("ML-KEM-768"))
        self.assert_rule(assessment, "QF-R5-005", "INFO")
        self.assertEqual(assessment["algorithm"]["family"], "ML-KEM")
        self.assertEqual(
            assessment["algorithm"]["quantum_exposure"],
            "not-shor-vulnerable",
        )
        self.assertIn(
            "does not demonstrate correct parameter selection",
            assessment["explanation"],
        )
        self.assertIn("compliance", assessment["severity_reason"])
        self.assertNotIn(assessment["severity"], ("HIGH", "CRITICAL"))
        self.assertIn(
            "observation alone does not establish compliance or security",
            assessment["recommendation"]["summary"],
        )
        self.assertIsNone(assessment["recommendation"]["compliance_claim"])

    def test_ml_dsa_observations(self):
        assessment = self.assess(sequence("ML-DSA-65"))
        self.assert_rule(assessment, "QF-R5-005", "INFO")
        self.assertEqual(assessment["algorithm"]["family"], "ML-DSA")
        self.assertEqual(assessment["algorithm"]["standardization"], "FIPS 204")
        self.assertIn(
            "no 'safe', 'secure' or 'compliant' conclusion",
            assessment["explanation"],
        )
        self.assertEqual(
            assessment["recommendation"]["priority"], "medium"
        )
        self.assertEqual(assessment["recommendation"]["migration_targets"], [])

    def test_unknown_algorithms(self):
        assessment = self.assess(event("Keygen Success", "FOO-9000"))
        self.assert_rule(assessment, "QF-R5-007", "UNKNOWN")
        self.assertEqual(assessment["algorithm"]["family"], "unknown")
        self.assertEqual(assessment["confidence"]["label"], "unknown")
        self.assertIn("not in the current classifier", assessment["explanation"])
        self.assertIn("could not be identified", assessment["severity_reason"])
        self.assertIn("Extend the classifier", " ".join(
            assessment["recommendation"]["actions"]
        ))

    def test_missing_key_sizes_are_explicit(self):
        assessment = self.assess(sequence("RSA"))
        parameters = assessment["key_parameters"]
        self.assertFalse(parameters["observed"])
        self.assertFalse(parameters["verified"])
        self.assertIn("modulus_bits", parameters["unobserved"])
        self.assertIn("No key parameters were observed", assessment["explanation"])
        self.assertIn("key parameters not observed", " ".join(assessment["unknowns"]))
        parameter_factor = next(
            factor
            for factor in assessment["confidence"]["factors"]
            if factor["name"] == "parameter_observation"
        )
        self.assertLess(parameter_factor["value"], 1.0)
        # Missing size must not invent a weak-key finding.
        self.assertNotEqual(assessment["severity"], "CRITICAL")

    def test_verified_weak_parameters_are_assessed(self):
        assessment = self.assess(
            sequence("RSA"),
            parameters={
                "source": "verified-inventory",
                "verified": True,
                "values": {"modulus_bits": 1024},
            },
        )
        self.assert_rule(assessment, "QF-R5-010", "CRITICAL")
        self.assertTrue(assessment["key_parameters"]["verified"])
        self.assertIn("below 2048", assessment["explanation"])
        self.assertEqual(
            assessment["recommendation"]["priority"], "critical"
        )

    def test_verified_strong_parameters_remain_algorithm_level(self):
        assessment = self.assess(
            sequence("RSA"),
            parameters={
                "source": "verified-inventory",
                "verified": True,
                "values": {"modulus_bits": 3072},
            },
        )
        self.assert_rule(assessment, "QF-R5-004", "HIGH")
        self.assertEqual(
            assessment["key_parameters"]["values"]["modulus_bits"], 3072
        )
        self.assertEqual(assessment["confidence"]["label"], "high")

    def test_incomplete_event_sequences(self):
        started_only = self.assess([event("Keygen Started", "EC")])
        self.assertFalse(started_only["observed_event"]["sequence_complete"])
        self.assertIsNone(started_only["operation"]["success"])
        self.assertIn(
            "keygen_outcome",
            started_only["observed_event"]["missing_sequence_steps"],
        )

        success_only = self.assess([event("Keygen Success", "EC")])
        self.assertFalse(success_only["observed_event"]["sequence_complete"])
        self.assertIn(
            "keygen_started",
            success_only["observed_event"]["missing_sequence_steps"],
        )
        self.assertIn("Only the outcome event was supplied", success_only[
            "explanation"
        ] + " " + " ".join(
            factor["rationale"]
            for factor in success_only["confidence"]["factors"]
        ))

    def test_conflicting_evidence(self):
        assessment = self.assess(
            [
                event("Keygen Success", "RSA", operation_id="op-1"),
                event("Keygen Failed", "RSA", operation_id="op-1"),
            ]
        )
        self.assert_rule(assessment, "QF-R5-009", "UNKNOWN")
        self.assertTrue(assessment["conflict"]["detected"])
        kinds = {
            detail["kind"] for detail in assessment["conflict"]["details"]
        }
        self.assertIn("outcome-conflict", kinds)
        self.assertIsNone(assessment["operation"]["success"])
        self.assertIn("conflict", assessment["explanation"].lower())
        self.assertEqual(assessment["confidence"]["label"], "unknown")

    def test_conflicting_algorithm_families(self):
        assessment = self.assess(
            [
                event("Keygen Success", "RSA", operation_id="op-1"),
                event("Keygen Success", "EC", operation_id="op-1"),
            ]
        )
        self.assert_rule(assessment, "QF-R5-009", "UNKNOWN")
        kinds = {
            detail["kind"] for detail in assessment["conflict"]["details"]
        }
        self.assertIn("algorithm-conflict", kinds)

    def test_action_event_type_mismatch_is_a_conflict(self):
        raw = event("Keygen Success", "RSA")
        raw["event_type"] = 3
        assessment = self.assess([raw])
        self.assert_rule(assessment, "QF-R5-009", "UNKNOWN")
        kinds = {
            detail["kind"] for detail in assessment["conflict"]["details"]
        }
        self.assertIn("action-event-type-conflict", kinds)

    def test_unsupported_cryptographic_operations(self):
        action = self.assess(event("Sign", "RSA"))
        self.assert_rule(action, "QF-R5-008", "UNKNOWN")
        self.assertEqual(action["operation"]["type"], "unsupported")
        self.assertIn("outside the supported key-generation lifecycle", action[
            "explanation"
        ])

        family = self.assess(event("Keygen Success", "AES-256-GCM"))
        self.assert_rule(family, "QF-R5-006", "UNKNOWN")
        self.assertEqual(family["algorithm"]["family"], "symmetric")
        self.assertIn("inconsistent", family["explanation"])

    def test_raw_events_are_not_modified_by_assessment(self):
        events = sequence("RSA")
        before = clone(events)
        self.assess(events)
        self.assertEqual(events, before)

    def test_every_required_field_is_present(self):
        assessment = self.assess(sequence("RSA"))
        required = {
            "observed_event",
            "algorithm",
            "operation",
            "key_parameters",
            "library_identity",
            "workload_identity",
            "severity",
            "confidence",
            "explanation",
            "recommendation",
            "evidence_refs",
            "rules",
        }
        self.assertTrue(required.issubset(assessment))
        self.assertEqual(assessment["observed_event"]["action"], ACTION_SUCCESS)
        self.assertEqual(
            assessment["observed_event"]["action_raw"], "Keygen Success"
        )
        self.assertEqual(assessment["observed_event"]["event_type"], 2)
        self.assertTrue(assessment["workload_identity"]["process_resolved"])
        self.assertTrue(assessment["library_identity"]["resolved"])


if __name__ == "__main__":
    unittest.main()
