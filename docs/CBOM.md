# CycloneDX CBOM export

QFense exports a **CycloneDX 1.7** Cryptography Bill of Materials from runtime
observations. The exporter is intentionally conservative: it reports what the
kernel probes observed and refuses to infer a scheme, family or key size that
was not observed.

Endpoint: `GET /export-cbom` (dashboard-authenticated). Module: `cbom.py`.
Schemas: [`schemas/cyclonedx/`](../schemas/cyclonedx/) (official 1.7 JSON schema
and referenced definitions, vendored).

## 1. What is exported

The endpoint selects up to the **50 most recent** rows with
`action = 'Keygen Success'`, builds one `cryptographic-asset` component per row,
and validates the whole document against the official schema before returning
it. A validation failure returns HTTP 500 instead of an invalid BOM.

Example component:

```json
{
  "type": "cryptographic-asset",
  "bom-ref": "qfense-algorithm-42",
  "name": "process-4242-cgroup-07e2d86d6dbc",
  "description": "Observed algorithm string 'RSA' from a QFense keygen event. The concrete CycloneDX algorithm family and scheme were not observed, so they are intentionally not inferred.",
  "cryptoProperties": {
    "assetType": "algorithm",
    "algorithmProperties": {
      "primitive": "unknown",
      "cryptoFunctions": ["keygen"]
    }
  },
  "properties": [
    {"name": "qfense:observed-algorithm", "value": "RSA"},
    {"name": "qfense:event-id", "value": "agent-123-0"},
    {"name": "qfense:source", "value": "kubernetes-core-agent"},
    {"name": "qfense:container-id", "value": "Host Process"},
    {"name": "qfense:namespace", "value": "UNRESOLVED"},
    {"name": "qfense:pod-name", "value": "UNRESOLVED"},
    {"name": "qfense:attribution", "value": "UNRESOLVED workload, container Host Process"},
    {"name": "qfense:workload-resolved", "value": "false"}
  ]
}
```

Every component carries the same property set. `qfense:container-id`,
`qfense:namespace`, and `qfense:pod-name` are copied from the stored event; when
the event has no Kubernetes workload identity they are the literal string
`UNRESOLVED`, never a guess. `qfense:attribution` is the display form used by
the report, and `qfense:workload-resolved` is `"true"` only when both namespace
and pod name are known. The property names are stable, so a consumer can filter
unresolved assets with a single string comparison.

## 2. Mapping policy

`classify_algorithm()` maps only exact CycloneDX family names. For example:

| Observed string | `algorithmFamily` | `primitive` |
|---|---|---|
| `AES` | `AES` | `block-cipher` |
| `ML-KEM` | `ML-KEM` | `key-agree` |
| `RSA` | not emitted | `unknown` |
| `EC` | not emitted | `unknown` |
| `Unknown` | not emitted | `unknown` |

OpenSSL reports `RSA` or `EC`, not `RSASSA-PSS`, `RSAES-OAEP`, or a curve/key
size. QFense does not invent those values. A generic name remains a generic
component with `primitive = "unknown"` and the exact observed string in a
property.

## 3. What the BOM is not

- It is **not** a deduplicated inventory. One component is emitted per stored
  success event. Two events for the same algorithm produce two components with
  different `bom-ref`/`event-id`.
- It is **not** a statement that a component is used safely, is compliant, or
  is reachable from an application entry point.
- It is **not** a complete runtime inventory: only supported libraries and
  observed key-generation calls appear. TLS cipher-suite negotiation, signing,
  verification, encryption/decryption and key derivation are not instrumented.
- It does **not** include key length, scheme, usage, lifetime or certificate
  metadata. Those are explicitly unobserved.

## 4. Relationship to static CBOMs

Static scanners (for example PQCA `cbomkit`, CycloneDX `cdxgen`, Syft and the
companion QFense-CBOM-Scanner) inventory files, package manifests and source
code. They can answer "is this library present?" but not "did this process
generate a key at runtime?".

QFense complements them:

| Question | Static CBOM | QFense runtime CBOM |
|---|---|---|
| library present on disk | yes | only if mapped and attached |
| algorithm actually invoked | no | yes, for supported calls |
| short-lived process | may be missed | observed at runtime |
| container identity at event time | no | yes, from `cgroup_id` |
| key size / scheme / usage | sometimes from source | no (not observed) |
| application reachability | partial | no |

`correlation.py` compares the two and labels drift. See
[CORRELATION.md](CORRELATION.md).

## 5. Validation and reproducibility

```bash
# from the dashboard session
curl -sS -b cookies.txt http://127.0.0.1:5000/export-cbom > cbom.json
python3 - <<'PY'
import json, cbom
cbom.validate_cbom(json.load(open("cbom.json")))
print("valid CycloneDX 1.7")
PY
```

The Phase 8 evidence includes a real exported BOM and its validation result in
[`evidence/phase8/cbom.json`](evidence/phase8/cbom.json) and
[`evidence/phase8/cbom-validation.txt`](evidence/phase8/cbom-validation.txt).
