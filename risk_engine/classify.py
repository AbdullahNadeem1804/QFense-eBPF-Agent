"""Cryptographic algorithm classification for observed names.

The agent reports the string an application passed to
``EVP_PKEY_CTX_new_from_name`` (for example ``RSA``, ``EC``, ``X25519`` or
``ML-KEM-768``). That string identifies an algorithm family; it does not prove a
key size, curve, scheme or parameter set. Classification therefore keeps two
layers separate:

* ``family`` / ``kind`` / ``quantum_exposure`` describe what the name
  identifies.
* ``name_claims`` records parameter-looking tokens that appear in the name.
  These claims are always ``verified: False``. A generic ``RSA`` name produces
  no scheme and no modulus size.

Nothing in this module maps a family directly to a severity. Rules consume the
classification and the operation evidence separately.
"""

import re

CLASSIFIER_VERSION = "1.0.0"

FAMILY_METADATA = {
    "RSA": {
        "kind": "public-key",
        "quantum_exposure": "shor-vulnerable",
        "hardness": "integer factorisation",
        "standardization": "deployed",
    },
    "ECC": {
        "kind": "public-key",
        "quantum_exposure": "shor-vulnerable",
        "hardness": "elliptic-curve discrete logarithm",
        "standardization": "deployed",
    },
    "XDH": {
        "kind": "public-key",
        "quantum_exposure": "shor-vulnerable",
        "hardness": "elliptic-curve discrete logarithm",
        "standardization": "RFC 7748",
    },
    "EdDSA": {
        "kind": "public-key",
        "quantum_exposure": "shor-vulnerable",
        "hardness": "elliptic-curve discrete logarithm",
        "standardization": "RFC 8032",
    },
    "DH": {
        "kind": "public-key",
        "quantum_exposure": "shor-vulnerable",
        "hardness": "finite-field discrete logarithm",
        "standardization": "deployed",
    },
    "DSA": {
        "kind": "public-key",
        "quantum_exposure": "shor-vulnerable",
        "hardness": "finite-field discrete logarithm",
        "standardization": "deployed",
    },
    "ML-KEM": {
        "kind": "kem",
        "quantum_exposure": "not-shor-vulnerable",
        "hardness": "module learning with errors",
        "standardization": "FIPS 203",
    },
    "ML-DSA": {
        "kind": "signature",
        "quantum_exposure": "not-shor-vulnerable",
        "hardness": "module learning with errors",
        "standardization": "FIPS 204",
    },
    "SLH-DSA": {
        "kind": "signature",
        "quantum_exposure": "not-shor-vulnerable",
        "hardness": "hash-based signatures",
        "standardization": "FIPS 205",
    },
    "FN-DSA": {
        "kind": "signature",
        "quantum_exposure": "not-shor-vulnerable",
        "hardness": "NTRU lattice",
        "standardization": "FIPS 206 (draft)",
    },
    "symmetric": {
        "kind": "symmetric",
        "quantum_exposure": "not-applicable",
        "hardness": None,
        "standardization": "deployed",
    },
    "digest": {
        "kind": "digest",
        "quantum_exposure": "not-applicable",
        "hardness": None,
        "standardization": "deployed",
    },
    "unknown": {
        "kind": "unknown",
        "quantum_exposure": "unknown",
        "hardness": None,
        "standardization": "unknown",
    },
}

UNOBSERVED_PARAMETERS = {
    "RSA": ("modulus_bits", "scheme"),
    "ECC": ("curve", "field_bits"),
    "XDH": ("curve",),
    "EdDSA": ("curve",),
    "DH": ("group", "field_bits"),
    "DSA": ("modulus_bits", "field_bits"),
    "ML-KEM": ("parameter_set", "nist_level"),
    "ML-DSA": ("parameter_set", "nist_level"),
    "SLH-DSA": ("parameter_set", "security_bits"),
    "FN-DSA": ("parameter_set",),
    "symmetric": ("key_bits", "mode"),
    "digest": (),
    "unknown": ("algorithm_identification",),
}

_RSA_SIZES = {1024, 2048, 3072, 4096, 8192}
_CURVES = {
    "P256": ("P-256", 256),
    "P-256": ("P-256", 256),
    "PRIME256V1": ("P-256", 256),
    "SECP256R1": ("P-256", 256),
    "SECP256K1": ("secp256k1", 256),
    "P384": ("P-384", 384),
    "P-384": ("P-384", 384),
    "SECP384R1": ("P-384", 384),
    "P521": ("P-521", 521),
    "P-521": ("P-521", 521),
    "SECP521R1": ("P-521", 521),
    "BRAINPOOLP256R1": ("brainpoolP256r1", 256),
    "BRAINPOOLP384R1": ("brainpoolP384r1", 384),
    "BRAINPOOLP512R1": ("brainpoolP512r1", 512),
}
_ML_KEM_LEVELS = {"512": 1, "768": 3, "1024": 5}
_ML_DSA_LEVELS = {"44": 2, "65": 3, "87": 5}
_SYMMETRIC_TOKENS = (
    "AES",
    "CHACHA20",
    "CHACHA",
    "CAMELLIA",
    "ARIA",
    "DES",
    "3DES",
    "RC4",
    "RC2",
    "HMAC",
    "CMAC",
    "GMAC",
)
_DIGEST_TOKENS = (
    "SHA1",
    "SHA224",
    "SHA256",
    "SHA384",
    "SHA512",
    "SHA3",
    "SHAKE",
    "MD5",
    "MD4",
    "BLAKE2",
    "SM3",
    "RIPEMD",
)

_TOKEN_SPLIT = re.compile(r"[^A-Za-z0-9#]+")


class ClassificationError(ValueError):
    """Raised when the input is not a usable observation record."""


def tokenize(raw):
    """Split an algorithm name into upper-case alphanumeric tokens."""
    if raw is None:
        return []
    return [token for token in _TOKEN_SPLIT.split(str(raw).strip().upper()) if token]


def _family(tokens, source):
    """Return (family, detection_confidence, matched_token)."""
    token_set = set(tokens)

    if "MLKEM" in token_set or ("ML" in token_set and "KEM" in token_set):
        return "ML-KEM", "high", "ML-KEM"
    if "KYBER" in token_set:
        return "ML-KEM", "high", "KYBER"
    if "MLDSA" in token_set or ("ML" in token_set and "DSA" in token_set):
        return "ML-DSA", "high", "ML-DSA"
    if "DILITHIUM" in token_set:
        return "ML-DSA", "high", "DILITHIUM"
    if "SLHDSA" in token_set or ("SLH" in token_set and "DSA" in token_set):
        return "SLH-DSA", "high", "SLH-DSA"
    if "SPHINCS" in token_set or "SPHINCSPLUS" in token_set:
        return "SLH-DSA", "high", "SPHINCS+"
    if "FNDSA" in token_set or "FALCON" in token_set or {"FN", "DSA"} <= token_set:
        return "FN-DSA", "high", "FN-DSA"
    if "X25519" in token_set or "X448" in token_set:
        return "XDH", "high", next(t for t in tokens if t in ("X25519", "X448"))
    if "ED25519" in token_set or "ED448" in token_set:
        return "EdDSA", "high", next(t for t in tokens if t in ("ED25519", "ED448"))
    if "RSA" in token_set or "RSAENCRYPTION" in token_set:
        return "RSA", "high", "RSA"
    if token_set & {"EC", "ECDSA", "ECDH", "IDECPUBLICKEY", "ECPUBLICKEY"}:
        return "ECC", "high", "EC"
    if token_set & set(_CURVES):
        return "ECC", "medium", "curve-name"
    if "DH" in token_set or "FFDHE" in token_set:
        return "DH", "high", "DH"
    if "DSA" in token_set:
        return "DSA", "high", "DSA"
    if token_set & set(_SYMMETRIC_TOKENS):
        return "symmetric", "high", "symmetric-name"
    if token_set & set(_DIGEST_TOKENS):
        return "digest", "high", "digest-name"
    # Substring fallbacks only after exact tokens failed.
    if "MLKEM" in source or "KYBER" in source:
        return "ML-KEM", "medium", "substring"
    if "MLDSA" in source or "DILITHIUM" in source:
        return "ML-DSA", "medium", "substring"
    if "RSA" in source:
        return "RSA", "medium", "substring"
    if "ECDSA" in source or "ECDH" in source or source.startswith("EC"):
        return "ECC", "medium", "substring"
    if "X25519" in source or "X448" in source:
        return "XDH", "medium", "substring"
    if "ED25519" in source or "ED448" in source:
        return "EdDSA", "medium", "substring"
    if any(token in source for token in _SYMMETRIC_TOKENS):
        return "symmetric", "medium", "substring"
    if any(token in source for token in _DIGEST_TOKENS):
        return "digest", "medium", "substring"
    return "unknown", "unknown", None


def _name_claims(family, tokens, source):
    """Extract parameter-looking tokens. Never marked as verified."""
    claims = {}
    if family == "RSA":
        for token in tokens:
            if token.isdigit() and int(token) in _RSA_SIZES:
                claims["modulus_bits"] = int(token)
                break
    if family in ("ECC", "XDH", "EdDSA"):
        for token in tokens:
            if token in _CURVES:
                curve, bits = _CURVES[token]
                claims["curve"] = curve
                claims["field_bits"] = bits
                break
        if family == "XDH" and "curve" not in claims:
            for token in ("X25519", "X448"):
                if token in tokens:
                    claims["curve"] = token
                    break
        if family == "EdDSA" and "curve" not in claims:
            for token in ("ED25519", "ED448"):
                if token in tokens:
                    claims["curve"] = token
                    break
    if family == "ML-KEM":
        for token in tokens:
            if token in _ML_KEM_LEVELS:
                claims["parameter_set"] = f"ML-KEM-{token}"
                claims["nist_level"] = _ML_KEM_LEVELS[token]
                break
    if family == "ML-DSA":
        for token in tokens:
            if token in _ML_DSA_LEVELS:
                claims["parameter_set"] = f"ML-DSA-{token}"
                claims["nist_level"] = _ML_DSA_LEVELS[token]
                break
    if family == "SLH-DSA":
        for token in tokens:
            match = re.match(r"^(128|192|256)[SF]?$", token)
            if match:
                claims["security_bits"] = int(match.group(1))
                break
    return claims


def _declared_scheme(tokens):
    """Record an RSA scheme only when the name itself spells it out.

    A generic ``RSA`` name yields ``None``. The classifier never invents
    ``PKCS#1``, ``PSS`` or ``OAEP`` from key-generation evidence.
    """
    token_set = set(tokens)
    if "PSS" in token_set:
        return {"name": "RSA-PSS", "source": "algorithm_name", "verified": False}
    if "OAEP" in token_set:
        return {"name": "RSA-OAEP", "source": "algorithm_name", "verified": False}
    if "PKCS1" in token_set or ("PKCS" in token_set and "1" in token_set):
        return {
            "name": "PKCS#1",
            "source": "algorithm_name",
            "verified": False,
        }
    return None


def classify(raw):
    """Classify one observed algorithm name.

    Returns a JSON-friendly dict. ``confidence`` describes confidence in the
    family classification, not confidence in any security conclusion.
    """
    if raw is not None and not isinstance(raw, str):
        raw = str(raw)
    tokens = tokenize(raw)
    source = " ".join(tokens)
    family, match_confidence, matched = _family(tokens, source)
    metadata = FAMILY_METADATA[family]
    standardization = metadata["standardization"]
    token_set = set(tokens)
    if family == "ML-KEM" and not (
        "MLKEM" in token_set or {"ML", "KEM"} <= token_set
    ):
        standardization = "pre-standard (Kyber)"
    elif family == "ML-DSA" and not (
        "MLDSA" in token_set or {"ML", "DSA"} <= token_set
    ):
        standardization = "pre-standard (Dilithium)"
    elif family == "SLH-DSA" and not (
        "SLHDSA" in token_set or {"SLH", "DSA"} <= token_set
    ):
        standardization = "pre-standard (SPHINCS+)"
    elif family == "FN-DSA" and not (
        "FNDSA" in token_set or {"FN", "DSA"} <= token_set
    ):
        standardization = "pre-standard (Falcon)"
    claims = _name_claims(family, tokens, source)
    scheme = _declared_scheme(tokens) if family == "RSA" else None

    if raw is None or not str(raw).strip():
        rationale = "No algorithm name was present in the observed evidence."
        confidence = "unknown"
    elif family == "unknown":
        rationale = (
            f"The observed name {raw!r} did not match any classified algorithm "
            "family. No quantum-exposure conclusion is made."
        )
        confidence = "unknown"
    else:
        rationale = (
            f"The observed name {raw!r} was classified as family {family} "
            f"from token {matched!r}. Classification uses the name only; it "
            "does not establish key size, curve, scheme or parameter set."
        )
        confidence = "high" if match_confidence == "high" else "medium"

    return {
        "raw": raw,
        "tokens": tokens,
        "family": family,
        "family_label": family,
        "kind": metadata["kind"],
        "quantum_exposure": metadata["quantum_exposure"],
        "hardness": metadata["hardness"],
        "standardization": standardization,
        "declared_scheme": scheme,
        "name_claims": claims,
        "name_claim_provenance": "algorithm_name" if claims else None,
        "name_claims_verified": False,
        "unobserved_parameters": list(UNOBSERVED_PARAMETERS.get(family, ())),
        "confidence": confidence,
        "rationale": rationale,
        "classifier_version": CLASSIFIER_VERSION,
    }


def merge_classifications(classifications):
    """Collapse several classifications into one observation-level summary.

    Distinct families are preserved in ``families``; the merged family becomes
    ``MULTIPLE`` so downstream rules treat it as a conflict rather than picking
    one arbitrarily. An unclassifiable name beside a single known family is
    noted but does not fabricate a second family.
    """
    families = sorted(
        {item["family"] for item in classifications if item and item["family"]}
    )
    known = [family for family in families if family != "unknown"]
    if not known:
        return next(
            (
                item
                for item in classifications
                if item and item.get("raw")
            ),
            classify(None),
        )
    if len(known) == 1:
        merged = dict(classifications[0]) if len(families) == 1 else dict(
            next(item for item in classifications if item["family"] == known[0])
        )
        if "unknown" in families:
            merged = dict(merged)
            merged["mixed_unclassified"] = True
            merged["rationale"] = (
                merged["rationale"]
                + " At least one additional event carried an unclassifiable "
                "algorithm name."
            )
        return merged
    raws = [item["raw"] for item in classifications if item and item.get("raw")]
    return {
        "raw": " + ".join(str(raw) for raw in raws),
        "tokens": [],
        "family": "MULTIPLE",
        "family_label": "MULTIPLE",
        "kind": "unknown",
        "quantum_exposure": "unknown",
        "hardness": None,
        "standardization": "unknown",
        "declared_scheme": None,
        "name_claims": {},
        "name_claim_provenance": None,
        "name_claims_verified": False,
        "unobserved_parameters": ["algorithm_identification"],
        "families": known,
        "confidence": "unknown",
        "rationale": (
            "Multiple distinct algorithm families were observed in one "
            "observation: " + ", ".join(known) + "."
        ),
        "classifier_version": CLASSIFIER_VERSION,
    }
