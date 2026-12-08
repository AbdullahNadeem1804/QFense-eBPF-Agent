#!/usr/bin/env python3
"""CycloneDX 1.7 CBOM export for QFense.

The exporter is deliberately conservative. The sensor observes generic
algorithm names from OpenSSL (for example "RSA" or "EC"), not the concrete
CycloneDX family or scheme (for example RSASSA-PSS versus RSAES-OAEP). Those
concrete values are therefore not inferred. A component carries the exact
observed string and marks the primitive as unknown unless the observed value is
itself an exact CycloneDX family name.
"""

import datetime
import json
import pathlib

import jsonschema

SCHEMA_DIR = pathlib.Path(__file__).resolve().parent / "schemas" / "cyclonedx"
SCHEMA_FILES = (
    "bom-1.7.schema.json",
    "cryptography-defs.schema.json",
    "jsf-0.82.schema.json",
    "spdx.schema.json",
)

# Exact CycloneDX 1.7 algorithm family -> primitive. Only exact observed names
# are mapped. Generic names such as RSA and EC are intentionally absent.
FAMILY_PRIMITIVES = {
    "3DES": "block-cipher",
    "AES": "block-cipher",
    "ARIA": "block-cipher",
    "BLAKE2": "hash",
    "BLAKE3": "hash",
    "Blowfish": "block-cipher",
    "CAMELLIA": "block-cipher",
    "CAST5": "block-cipher",
    "CAST6": "block-cipher",
    "ChaCha20": "stream-cipher",
    "DES": "block-cipher",
    "DSA": "signature",
    "ECDH": "key-agree",
    "ECDSA": "signature",
    "EdDSA": "signature",
    "HMAC": "mac",
    "ML-DSA": "signature",
    "ML-KEM": "kem",
    "PBKDF2": "kdf",
    "Poly1305": "mac",
    "RC4": "stream-cipher",
    "RSAES-OAEP": "pke",
    "RSAES-PKCS1": "pke",
    "RSASSA-PKCS1": "signature",
    "RSASSA-PSS": "signature",
    "Salsa20": "stream-cipher",
    "SHA-1": "hash",
    "SHA-2": "hash",
    "SHA-3": "hash",
    "SLH-DSA": "signature",
    "SM3": "hash",
    "SM4": "block-cipher",
    "Twofish": "block-cipher",
    "Whirlpool": "hash",
    "X3DH": "key-agree",
    "XMSS": "signature",
    "bcrypt": "kdf",
    "scrypt": "kdf",
    "yescrypt": "kdf",
}

_FAMILY_BY_CASEFOLD = {name.casefold(): name for name in FAMILY_PRIMITIVES}


def _load_schema_store():
    store = {}
    for name in SCHEMA_FILES:
        path = SCHEMA_DIR / name
        with path.open("r", encoding="utf-8") as handle:
            schema = json.load(handle)
        if schema.get("$id"):
            store[schema["$id"]] = schema
    with (SCHEMA_DIR / "bom-1.7.schema.json").open("r", encoding="utf-8") as handle:
        bom_schema = json.load(handle)
    return bom_schema, store


BOM_1_7_SCHEMA, SCHEMA_STORE = _load_schema_store()


def _row_dict(row):
    if isinstance(row, dict):
        return row
    if hasattr(row, "keys"):
        return {key: row[key] for key in row.keys()}
    raise TypeError("CBOM rows must be mappings or sqlite3.Row instances")


def _workload_resolved(row):
    namespace = str(row.get("namespace") or "UNRESOLVED")
    pod = str(row.get("pod_name") or "UNRESOLVED")
    return namespace not in {"", "UNRESOLVED", "unknown"} and pod not in {
        "",
        "UNRESOLVED",
        "unknown",
    }


def _attribution(row):
    namespace = str(row.get("namespace") or "UNRESOLVED")
    pod = str(row.get("pod_name") or "UNRESOLVED")
    if _workload_resolved(row):
        return f"{namespace}/{pod}"
    if str(row.get("container_id") or "") not in {"", "UNRESOLVED"}:
        return f"UNRESOLVED workload, container {row.get('container_id')}"
    return "UNRESOLVED"


def classify_algorithm(observed):
    """Return (family or None, primitive) for an observed algorithm string."""
    text = str(observed or "").strip()
    family = _FAMILY_BY_CASEFOLD.get(text.casefold())
    if family is None:
        return None, "unknown"
    return family, FAMILY_PRIMITIVES[family]


def _timestamp(generated_at):
    if generated_at is None:
        generated_at = datetime.datetime.now(datetime.timezone.utc)
    if generated_at.tzinfo is None:
        generated_at = generated_at.replace(tzinfo=datetime.timezone.utc)
    return generated_at.astimezone(datetime.timezone.utc).isoformat().replace(
        "+00:00", "Z"
    )


def build_cbom(rows, generated_at=None):
    """Build a CycloneDX 1.7 BOM from persisted Keygen Success rows."""
    components = []
    for index, raw_row in enumerate(rows):
        row = _row_dict(raw_row)
        observed = str(row.get("algorithm") or "Unknown")
        family, primitive = classify_algorithm(observed)
        algorithm_properties = {
            "primitive": primitive,
            "cryptoFunctions": ["keygen"],
        }
        if family:
            algorithm_properties["algorithmFamily"] = family

        row_id = row.get("id")
        if row_id is None:
            row_id = f"row-{index}"
        component = {
            "type": "cryptographic-asset",
            "bom-ref": f"qfense-algorithm-{row_id}",
            "name": f"process-{row.get('pid')}-cgroup-{row.get('container_id')}",
            "description": (
                f"Observed algorithm string {observed!r} from a QFense keygen event. "
                + (
                    f"Mapped to CycloneDX family {family!r} because the observed "
                    "string is an exact family name."
                    if family
                    else "The concrete CycloneDX algorithm family and scheme were "
                    "not observed, so they are intentionally not inferred."
                )
            ),
            "cryptoProperties": {
                "assetType": "algorithm",
                "algorithmProperties": algorithm_properties,
            },
            "properties": [
                {"name": "qfense:observed-algorithm", "value": observed},
                {
                    "name": "qfense:event-id",
                    "value": str(row.get("event_id") or ""),
                },
                {
                    "name": "qfense:source",
                    "value": str(row.get("source") or ""),
                },
                {
                    "name": "qfense:container-id",
                    "value": str(row.get("container_id") or "UNRESOLVED"),
                },
                {
                    "name": "qfense:namespace",
                    "value": str(row.get("namespace") or "UNRESOLVED"),
                },
                {
                    "name": "qfense:pod-name",
                    "value": str(row.get("pod_name") or "UNRESOLVED"),
                },
                {
                    "name": "qfense:attribution",
                    "value": _attribution(row),
                },
                {
                    "name": "qfense:workload-resolved",
                    "value": "true" if _workload_resolved(row) else "false",
                },
            ],
        }
        components.append(component)

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "metadata": {
            "timestamp": _timestamp(generated_at),
            "component": {
                "type": "application",
                "name": "QFense-eBPF-Agent",
            },
        },
        "components": components,
    }


def validate_cbom(cbom):
    """Validate a BOM against the vendored official CycloneDX 1.7 schema."""
    resolver = jsonschema.RefResolver(
        base_uri=BOM_1_7_SCHEMA["$id"],
        referrer=BOM_1_7_SCHEMA,
        store=SCHEMA_STORE,
    )
    validator = jsonschema.Draft7Validator(BOM_1_7_SCHEMA, resolver=resolver)
    errors = sorted(validator.iter_errors(cbom), key=lambda error: list(error.path))
    if errors:
        raise jsonschema.ValidationError(
            "; ".join(error.message for error in errors)
        )
    return True
