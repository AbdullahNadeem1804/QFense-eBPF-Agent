"""Confidence methodology tests."""

import unittest

from helpers import event, sequence

import risk_engine
from risk_engine.confidence import compute_confidence
from risk_engine.normalize import normalize_evidence
from risk_engine.rules import rule


class ConfidenceTests(unittest.TestCase):
    def _confidence(self, events, rule_id, parameters=None):
        observation = normalize_evidence(events, parameters=parameters)
        return compute_confidence(observation, rule(rule_id))

    def test_factors_are_named_and_complete(self):
        confidence = risk_engine.assess_event(event("Keygen Success"))["confidence"]
        names = [factor["name"] for factor in confidence["factors"]]
        self.assertEqual(
            names,
            [
                "evidence_strength",
                "sequence_completeness",
                "identity_resolution",
                "parameter_observation",
                "classification_certainty",
                "conflict_penalty",
            ],
        )
        for factor in confidence["factors"]:
            self.assertGreaterEqual(factor["value"], 0)
            self.assertLessEqual(factor["value"], 1)
            self.assertTrue(factor["rationale"])

    def test_score_and_label_are_consistent(self):
        confidence = risk_engine.assess_event(event("Keygen Success"))["confidence"]
        score = confidence["score"]
        expected = (
            "high"
            if score >= 0.80
            else "medium"
            if score >= 0.60
            else "low"
            if score >= 0.40
            else "unknown"
        )
        self.assertEqual(confidence["label"], expected)
        self.assertGreaterEqual(score, 0)
        self.assertLessEqual(score, 1)

    def test_started_without_outcome_is_capped_at_medium(self):
        confidence = self._confidence(
            [event("Context Created"), event("Keygen Started")], "QF-R5-002"
        )
        self.assertEqual(confidence["cap"], "medium")
        self.assertEqual(confidence["label"], "medium")

    def test_complete_sequence_raises_confidence(self):
        incomplete = self._confidence([event("Keygen Success")], "QF-R5-004")
        complete = self._confidence(sequence(), "QF-R5-004")
        self.assertGreater(complete["score"], incomplete["score"])

    def test_missing_parameters_lower_material_confidence(self):
        missing = self._confidence(sequence(), "QF-R5-004")
        verified = self._confidence(
            sequence(),
            "QF-R5-004",
            parameters={
                "source": "verified-inventory",
                "verified": True,
                "values": {"modulus_bits": 2048},
            },
        )
        missing_factor = next(
            item
            for item in missing["factors"]
            if item["name"] == "parameter_observation"
        )
        verified_factor = next(
            item
            for item in verified["factors"]
            if item["name"] == "parameter_observation"
        )
        self.assertLess(missing_factor["value"], 1.0)
        self.assertEqual(verified_factor["value"], 1.0)
        self.assertGreater(verified["score"], missing["score"])

    def test_unresolved_identity_lowers_confidence(self):
        resolved = self._confidence(sequence(), "QF-R5-004")
        unresolved_events = [
            event(
                "Keygen Success",
                process_identity="UNRESOLVED",
                library_path="UNRESOLVED",
                pod_name="UNRESOLVED",
                container="UNRESOLVED",
            )
        ]
        unresolved = self._confidence(unresolved_events, "QF-R5-004")
        self.assertLess(unresolved["score"], resolved["score"])

    def test_conflict_lowers_confidence_and_is_capped(self):
        confidence = self._confidence(
            [event("Keygen Success"), event("Keygen Failed")], "QF-R5-009"
        )
        self.assertEqual(confidence["label"], "unknown")
        self.assertEqual(confidence["cap"], "low")
        penalty = next(
            item
            for item in confidence["factors"]
            if item["name"] == "conflict_penalty"
        )
        self.assertEqual(penalty["value"], 0.5)

    def test_unknown_algorithm_has_unknown_confidence(self):
        assessment = risk_engine.assess_event(event("Keygen Success", "FOO-9000"))
        self.assertEqual(assessment["confidence"]["label"], "unknown")
        classification = next(
            item
            for item in assessment["confidence"]["factors"]
            if item["name"] == "classification_certainty"
        )
        self.assertLess(classification["value"], 1.0)

    def test_confidence_is_deterministic(self):
        first = risk_engine.assess_event(event("Keygen Success"))
        second = risk_engine.assess_event(event("Keygen Success"))
        self.assertEqual(first["confidence"], second["confidence"])
        self.assertEqual(first["assessment_id"], second["assessment_id"])

    def test_interpretation_is_not_a_probability_claim(self):
        confidence = risk_engine.assess_event(event("Keygen Success"))["confidence"]
        self.assertIn("not the probability", confidence["interpretation"])
        self.assertEqual(
            confidence["methodology_version"],
            risk_engine.CONFIDENCE_METHODOLOGY_VERSION,
        )


if __name__ == "__main__":
    unittest.main()
