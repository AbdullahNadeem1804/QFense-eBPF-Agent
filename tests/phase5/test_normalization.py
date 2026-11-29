"""Evidence normalization tests: observed, missing and derived fields."""

import unittest

from helpers import clone, event, sequence

from risk_engine.normalize import (
    ACTION_SUCCESS,
    EvidenceError,
    detect_conflicts,
    normalize_event,
    normalize_evidence,
)


class EventNormalizationTests(unittest.TestCase):
    def test_empty_event_invents_nothing(self):
        normalized = normalize_event({})
        self.assertIsNone(normalized["algorithm_raw"])
        self.assertIsNone(normalized["action"])
        self.assertFalse(normalized["supported_action"])
        self.assertIsNone(normalized["success"])
        self.assertEqual(normalized["algorithm"]["family"], "unknown")
        self.assertFalse(normalized["key_parameters"]["observed"])
        self.assertFalse(normalized["library"]["resolved"])
        self.assertFalse(normalized["workload"]["process_resolved"])
        self.assertFalse(normalized["workload"]["workload_resolved"])

    def test_success_is_derived_from_the_observed_action_only(self):
        self.assertTrue(normalize_event(event("Keygen Success"))["success"])
        self.assertFalse(normalize_event(event("Keygen Failed"))["success"])
        self.assertIsNone(normalize_event(event("Keygen Started"))["success"])
        self.assertIsNone(normalize_event(event("Context Created"))["success"])
        self.assertIsNone(normalize_event(event("Sign"))["success"])

    def test_unsupported_action_is_not_guessed(self):
        normalized = normalize_event(event("Sign"))
        self.assertIsNone(normalized["action"])
        self.assertFalse(normalized["supported_action"])
        self.assertEqual(normalized["action_raw"], "Sign")

    def test_raw_event_is_not_mutated(self):
        raw = event("Keygen Success", "RSA")
        before = clone(raw)
        normalize_event(raw)
        self.assertEqual(raw, before)

    def test_missing_parameters_are_explicit(self):
        normalized = normalize_event(event("Keygen Success", "RSA"))
        parameters = normalized["key_parameters"]
        self.assertFalse(parameters["observed"])
        self.assertFalse(parameters["verified"])
        self.assertEqual(parameters["source"], "not-observed")
        self.assertEqual(parameters["values"], {})
        self.assertIn("modulus_bits", parameters["unobserved"])
        self.assertIn("scheme", parameters["unobserved"])

    def test_name_claims_are_not_parameter_observations(self):
        normalized = normalize_event(event("Keygen Success", "RSA-2048"))
        parameters = normalized["key_parameters"]
        self.assertEqual(parameters["name_claims"]["modulus_bits"], 2048)
        self.assertFalse(parameters["name_claims_verified"])
        self.assertFalse(parameters["observed"])

    def test_verified_parameters_are_marked_observed(self):
        normalized = normalize_event(
            event("Keygen Success", "RSA"),
            parameters={
                "source": "verified-inventory",
                "verified": True,
                "values": {"modulus_bits": 2048},
            },
        )
        parameters = normalized["key_parameters"]
        self.assertTrue(parameters["observed"])
        self.assertTrue(parameters["verified"])
        self.assertEqual(parameters["values"]["modulus_bits"], 2048)
        self.assertNotIn("modulus_bits", parameters["unobserved"])

    def test_unverified_supplied_parameters_are_not_promoted(self):
        normalized = normalize_event(
            event("Keygen Success", "RSA"),
            parameters={
                "source": "caller",
                "verified": False,
                "values": {"modulus_bits": 1024},
            },
        )
        parameters = normalized["key_parameters"]
        self.assertTrue(parameters["observed"])
        self.assertFalse(parameters["verified"])

    def test_evidence_ref_is_deterministic_and_event_specific(self):
        first = normalize_event(event("Keygen Success", "RSA", event_id="a"))
        again = normalize_event(event("Keygen Success", "RSA", event_id="a"))
        second = normalize_event(event("Keygen Success", "RSA", event_id="b"))
        self.assertEqual(first["evidence_ref"], again["evidence_ref"])
        self.assertNotEqual(first["evidence_ref"], second["evidence_ref"])
        self.assertEqual(first["evidence_ref"], "event:a")

    def test_missing_event_id_gets_a_stable_content_ref(self):
        raw = event("Keygen Success", "RSA", event_id=None)
        raw.pop("event_id", None)
        first = normalize_event(raw)
        second = normalize_event(raw)
        self.assertTrue(first["evidence_ref"].startswith("ev-"))
        self.assertEqual(first["evidence_ref"], second["evidence_ref"])

    def test_empty_evidence_is_rejected(self):
        with self.assertRaises(EvidenceError):
            normalize_evidence([])
        with self.assertRaises(EvidenceError):
            normalize_evidence("not an event")


class SequenceNormalizationTests(unittest.TestCase):
    def test_complete_sequence(self):
        observation = normalize_evidence(sequence())
        self.assertTrue(observation["sequence_complete"])
        self.assertEqual(observation["actions_observed"], [
            "Context Created",
            "Keygen Started",
            "Keygen Success",
        ])
        self.assertEqual(observation["missing_sequence_steps"], [])
        self.assertEqual(observation["operation_type"], "key_generation")
        self.assertTrue(observation["success"])

    def test_started_without_outcome_is_incomplete(self):
        observation = normalize_evidence(
            [event("Keygen Started"), event("Context Created")]
        )
        self.assertFalse(observation["sequence_complete"])
        self.assertIn("keygen_outcome", observation["missing_sequence_steps"])
        self.assertIsNone(observation["success"])
        self.assertEqual(observation["action"], "Keygen Started")

    def test_success_without_start_is_incomplete(self):
        observation = normalize_evidence([event("Keygen Success")])
        self.assertFalse(observation["sequence_complete"])
        self.assertIn("keygen_started", observation["missing_sequence_steps"])

    def test_success_and_failure_conflict(self):
        observation = normalize_evidence(
            [event("Keygen Success"), event("Keygen Failed")]
        )
        self.assertTrue(observation["conflict"])
        self.assertIsNone(observation["success"])
        kinds = {item["kind"] for item in observation["conflicts"]}
        self.assertIn("outcome-conflict", kinds)

    def test_action_event_type_mismatch_conflict(self):
        raw = event("Keygen Success")
        raw["event_type"] = 3
        observation = normalize_evidence([raw])
        kinds = {item["kind"] for item in observation["conflicts"]}
        self.assertIn("action-event-type-conflict", kinds)

    def test_multiple_algorithm_families_conflict(self):
        observation = normalize_evidence(
            [event("Context Created", "RSA"), event("Context Created", "EC")]
        )
        kinds = {item["kind"] for item in observation["conflicts"]}
        self.assertIn("algorithm-conflict", kinds)
        self.assertEqual(observation["algorithm"]["family"], "MULTIPLE")

    def test_multiple_operation_ids_conflict(self):
        observation = normalize_evidence(
            [
                event("Keygen Success", operation_id="op-1"),
                event("Keygen Started", operation_id="op-2"),
            ]
        )
        kinds = {item["kind"] for item in observation["conflicts"]}
        self.assertIn("operation-id-conflict", kinds)

    def test_conflicts_are_empty_for_one_clean_operation(self):
        observation = normalize_evidence(sequence())
        self.assertFalse(observation["conflict"])
        self.assertEqual(detect_conflicts(observation["events"]), [])


if __name__ == "__main__":
    unittest.main()
