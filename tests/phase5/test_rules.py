"""Rule catalogue and versioning tests."""

import json
import re
import unittest

from helpers import event

import risk_engine
from risk_engine import rules
from risk_engine.versions import (
    ASSESSMENT_VERSION,
    RULESET_ID,
    RULESET_VERSION,
    SEVERITIES,
)

SEMVER = re.compile(r"^\d+\.\d+\.\d+$")


class RulesetVersioningTests(unittest.TestCase):
    def test_rule_ids_are_unique(self):
        ids = [rule.id for rule in rules.RULES]
        self.assertEqual(len(ids), len(set(ids)))

    def test_every_rule_is_versioned_and_well_formed(self):
        for rule in rules.RULES:
            self.assertRegex(rule.id, r"^QF-R5-\d{3}$")
            self.assertRegex(rule.version, SEMVER.pattern)
            self.assertIn(rule.severity, SEVERITIES)
            self.assertIn(
                rule.confidence_cap,
                (None, "high", "medium", "low", "unknown"),
            )
            self.assertTrue(rule.title)
            self.assertTrue(rule.description)
            self.assertTrue(rule.claim_scope)
            self.assertTrue(rule.conditions)
            self.assertGreater(rule.evidence_strength, 0)
            self.assertLessEqual(rule.evidence_strength, 1)

    def test_engine_versions_are_semver(self):
        for value in (
            risk_engine.ENGINE_VERSION,
            risk_engine.ASSESSMENT_VERSION,
            risk_engine.CLASSIFIER_VERSION,
            risk_engine.CONFIDENCE_METHODOLOGY_VERSION,
            RULESET_VERSION,
        ):
            self.assertRegex(value, SEMVER.pattern)

    def test_ruleset_hash_is_reproducible_from_the_manifest(self):
        manifest = rules.manifest()
        payload = {
            "ruleset_id": manifest["ruleset_id"],
            "ruleset_version": manifest["ruleset_version"],
            "rules": manifest["rules"],
        }
        import hashlib

        recomputed = "sha256:" + hashlib.sha256(
            json.dumps(
                payload, sort_keys=True, separators=(",", ":")
            ).encode()
        ).hexdigest()
        self.assertEqual(manifest["ruleset_hash"], recomputed)
        self.assertEqual(manifest["ruleset_hash"], rules.RULESET_HASH)

    def test_manifest_identifies_the_active_ruleset(self):
        manifest = risk_engine.ruleset_manifest()
        self.assertEqual(manifest["ruleset_id"], RULESET_ID)
        self.assertEqual(manifest["ruleset_version"], RULESET_VERSION)
        self.assertTrue(manifest["ruleset_hash"].startswith("sha256:"))
        self.assertEqual(
            manifest["changelog"][-1]["version"], RULESET_VERSION
        )

    def test_assessment_pins_ruleset_and_rule_versions(self):
        assessment = risk_engine.assess_event(event("Keygen Success"))
        self.assertEqual(assessment["ruleset"]["id"], RULESET_ID)
        self.assertEqual(
            assessment["ruleset"]["version"], RULESET_VERSION
        )
        self.assertEqual(
            assessment["ruleset"]["hash"], rules.RULESET_HASH
        )
        self.assertEqual(
            assessment["rule_version"], assessment["rules"][0]["version"]
        )
        self.assertEqual(
            assessment["assessment_version"], ASSESSMENT_VERSION
        )

    def test_unknown_rule_lookup_is_explicit(self):
        with self.assertRaises(KeyError):
            rules.rule("QF-R5-999")

    def test_parameter_rule_does_not_fire_without_verified_parameters(self):
        assessment = risk_engine.assess_event(event("Keygen Success", "RSA-1024"))
        self.assertEqual(assessment["rules"][0]["id"], "QF-R5-004")
        self.assertEqual(assessment["severity"], "HIGH")
        self.assertFalse(assessment["key_parameters"]["verified"])


if __name__ == "__main__":
    unittest.main()
