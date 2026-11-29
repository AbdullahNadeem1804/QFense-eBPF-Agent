"""Algorithm classification tests: family detection without scheme inference."""

import unittest

from helpers import event  # noqa: F401  (ensures repository root on sys.path)

import risk_engine
from risk_engine.classify import classify as classify_algo
from risk_engine.classify import merge_classifications


class FamilyClassificationTests(unittest.TestCase):
    def test_rsa_family(self):
        result = classify_algo("RSA")
        self.assertEqual(result["family"], "RSA")
        self.assertEqual(result["kind"], "public-key")
        self.assertEqual(result["quantum_exposure"], "shor-vulnerable")
        self.assertEqual(result["confidence"], "high")

    def test_generic_rsa_does_not_infer_scheme_or_size(self):
        result = classify_algo("RSA")
        self.assertIsNone(result["declared_scheme"])
        self.assertEqual(result["name_claims"], {})
        self.assertIn("modulus_bits", result["unobserved_parameters"])
        self.assertIn("scheme", result["unobserved_parameters"])

    def test_rsa_name_scheme_is_flagged_as_unverified_name_claim(self):
        result = classify_algo("RSA-PSS")
        self.assertEqual(result["family"], "RSA")
        self.assertEqual(result["declared_scheme"]["name"], "RSA-PSS")
        self.assertFalse(result["declared_scheme"]["verified"])
        self.assertEqual(result["declared_scheme"]["source"], "algorithm_name")

    def test_rsa_size_token_is_an_unverified_name_claim(self):
        result = classify_algo("RSA-2048")
        self.assertEqual(result["name_claims"]["modulus_bits"], 2048)
        self.assertEqual(result["name_claim_provenance"], "algorithm_name")
        self.assertFalse(result["name_claims_verified"])

    def test_ec_and_curve_name(self):
        result = classify_algo("EC-P256")
        self.assertEqual(result["family"], "ECC")
        self.assertEqual(result["name_claims"]["curve"], "P-256")
        self.assertEqual(result["name_claims"]["field_bits"], 256)
        self.assertFalse(result["name_claims_verified"])

    def test_x25519_and_ed25519_are_distinct_families(self):
        self.assertEqual(classify_algo("X25519")["family"], "XDH")
        self.assertEqual(classify_algo("Ed25519")["family"], "EdDSA")
        for name in ("X25519", "Ed25519"):
            self.assertEqual(
                classify_algo(name)["quantum_exposure"], "shor-vulnerable"
            )

    def test_ml_kem_parameters_and_standard(self):
        result = classify_algo("ML-KEM-768")
        self.assertEqual(result["family"], "ML-KEM")
        self.assertEqual(result["kind"], "kem")
        self.assertEqual(result["quantum_exposure"], "not-shor-vulnerable")
        self.assertEqual(result["standardization"], "FIPS 203")
        self.assertEqual(result["name_claims"]["parameter_set"], "ML-KEM-768")
        self.assertEqual(result["name_claims"]["nist_level"], 3)

    def test_ml_dsa_parameters_and_standard(self):
        result = classify_algo("ML-DSA-65")
        self.assertEqual(result["family"], "ML-DSA")
        self.assertEqual(result["kind"], "signature")
        self.assertEqual(result["quantum_exposure"], "not-shor-vulnerable")
        self.assertEqual(result["standardization"], "FIPS 204")
        self.assertEqual(result["name_claims"]["nist_level"], 3)

    def test_slh_dsa_and_fn_dsa(self):
        slh = classify_algo("SLH-DSA-SHA2-128s")
        self.assertEqual(slh["family"], "SLH-DSA")
        self.assertEqual(slh["standardization"], "FIPS 205")
        self.assertEqual(slh["name_claims"]["security_bits"], 128)
        fn = classify_algo("FN-DSA")
        self.assertEqual(fn["family"], "FN-DSA")
        self.assertEqual(fn["quantum_exposure"], "not-shor-vulnerable")

    def test_pre_standard_names_are_labelled(self):
        kyber = classify_algo("KYBER768")
        self.assertEqual(kyber["family"], "ML-KEM")
        self.assertIn("pre-standard", kyber["standardization"])
        dilithium = classify_algo("DILITHIUM3")
        self.assertEqual(dilithium["family"], "ML-DSA")
        self.assertIn("pre-standard", dilithium["standardization"])

    def test_unknown_algorithm(self):
        result = classify_algo("FOO-9000")
        self.assertEqual(result["family"], "unknown")
        self.assertEqual(result["quantum_exposure"], "unknown")
        self.assertEqual(result["confidence"], "unknown")
        self.assertIn("did not match", result["rationale"])

    def test_digest_and_symmetric_are_not_public_key(self):
        digest = classify_algo("SHA256")
        self.assertEqual(digest["family"], "digest")
        self.assertEqual(digest["quantum_exposure"], "not-applicable")
        symmetric = classify_algo("AES-256-GCM")
        self.assertEqual(symmetric["family"], "symmetric")
        self.assertEqual(symmetric["quantum_exposure"], "not-applicable")

    def test_multiple_families_merge_as_conflict_marker(self):
        merged = merge_classifications(
            [classify_algo("RSA"), classify_algo("EC")]
        )
        self.assertEqual(merged["family"], "MULTIPLE")
        self.assertEqual(merged["families"], ["ECC", "RSA"])
        self.assertEqual(merged["quantum_exposure"], "unknown")

    def test_unclassified_event_next_to_known_family_is_not_a_second_family(self):
        merged = merge_classifications(
            [classify_algo("RSA"), classify_algo("FOO")]
        )
        self.assertEqual(merged["family"], "RSA")
        self.assertTrue(merged["mixed_unclassified"])

    def test_classifier_version_is_exposed(self):
        self.assertEqual(
            classify_algo("RSA")["classifier_version"],
            risk_engine.CLASSIFIER_VERSION,
        )


if __name__ == "__main__":
    unittest.main()
