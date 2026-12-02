#!/usr/bin/env python3
"""Regenerate the Phase 3 correlation fixtures.

The baseline static inventory is produced by importing the real
QFense-CBOM-Scanner module and calling its public ``scan_directory`` and
``generate_cbom`` functions. The scanner is never modified. If the scanner is
not available, the checked-in baseline fixture is left in place.

The controlled dataset is synthetic. It is deliberately richer than the current
scanner output so that version matching, workload matching and ambiguity
handling can be evaluated. Its extra identity properties (library_path,
pod_uid, container_id, version) are optional CycloneDX properties; the current
scanner does not emit them.
"""

import argparse
import importlib.util
import json
import pathlib
import sys

REPO = pathlib.Path(__file__).resolve().parents[2]
FIXTURES = pathlib.Path(__file__).resolve().parent / "fixtures"
SCAN_TARGET = FIXTURES / "scan_target"
DEFAULT_SCANNER = pathlib.Path("/tmp/opencode/QFense-CBOM-Scanner/QFense-CBOM-Scanner.py")
FIXTURE_TIMESTAMP = "2026-11-29T00:00:00Z"

CONTAINER = {
    "a": "a" * 64,
    "b": "b" * 64,
    "c": "c" * 64,
    "d": "d" * 64,
    "e": "e" * 64,
    "f": "f" * 64,
    "g": "8" * 64,
    "h": "1" * 64,
    "i": "2" * 64,
    "j": "3" * 64,
    "k": "4" * 64,
    "m": "9" * 64,
    "n": "5" * 64,
    "weird": "7" * 64,
}

POD = {
    "a": "11111111-1111-4111-8111-111111111111",
    "b": "22222222-2222-4222-8222-222222222222",
    "c": "dddddddd-dddd-4ddd-8ddd-dddddddddddd",
    "d": "44444444-4444-4444-8444-444444444444",
    "e": "55555555-5555-4555-8555-555555555555",
    "f": "66666666-6666-4666-8666-666666666666",
    "g": "77777777-7777-4777-8777-777777777777",
    "h": "88888888-8888-4888-8888-888888888888",
    "i": "99999999-9999-4999-8999-999999999999",
    "j": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
    "k": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
    "m": "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee",
    "n": "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
    "weird": "ffffffff-ffff-4fff-8fff-ffffffffffff",
}


def write_json(path, document):
    pathlib.Path(path).write_text(
        json.dumps(document, indent=2) + "\n", encoding="utf-8"
    )


def write_jsonl(path, records):
    pathlib.Path(path).write_text(
        "".join(json.dumps(record, sort_keys=True) + "\n" for record in records),
        encoding="utf-8",
    )


def ingredient(name, value):
    return {"name": name, "value": str(value)}


def component(bom_ref, name, version=None, properties=None, crypto=False):
    item = {
        "type": "cryptographic-asset",
        "bom-ref": bom_ref,
        "name": name,
        "properties": [ingredient(key, value) for key, value in (properties or {}).items()],
    }
    if version is not None:
        item["version"] = version
    if crypto:
        item["cryptoProperties"] = {
            "assetType": "algorithm",
            "algorithmProperties": {
                "primitive": "pke",
                "cryptoFunctions": ["keygen"],
            },
        }
    return item


def baseline_static(scanner_path):
    if scanner_path is None or not pathlib.Path(scanner_path).exists():
        print(
            "scanner not found; keeping the checked-in baseline static fixture",
            file=sys.stderr,
        )
        return False
    spec = importlib.util.spec_from_file_location(
        "qfense_cbom_scanner", scanner_path
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    findings = module.scan_directory(str(SCAN_TARGET))
    findings.sort(
        key=lambda item: (item.get("file"), item.get("line"), item.get("name"))
    )
    document = json.loads(module.generate_cbom(findings))
    document["metadata"]["timestamp"] = FIXTURE_TIMESTAMP
    for item in document.get("components", []):
        for prop in item.get("properties", []):
            if prop.get("name") != "file_location":
                continue
            path = pathlib.Path(prop["value"])
            try:
                prop["value"] = str(path.resolve().relative_to(REPO))
            except ValueError:
                prop["value"] = path.name
    write_json(FIXTURES / "static_scanner_baseline.json", document)
    return True


def enriched_static():
    identity_a = {
        "language": "Python",
        "file_location": "services/payments/rsa_keys.py",
        "line_number": 10,
        "library_path": "/usr/lib/x86_64-linux-gnu/libcrypto.so.3",
        "pod_uid": POD["a"],
        "container_id": CONTAINER["a"],
    }
    identity_b = {
        "language": "Python",
        "file_location": "services/tls/ec_keys.py",
        "line_number": 9,
        "library_path": "/opt/lib/libcrypto.so.3",
        "pod_uid": POD["b"],
        "container_id": CONTAINER["b"],
    }
    identity_d = {
        "language": "Python",
        "file_location": "services/payments/legacy_rsa.py",
        "line_number": 20,
        "library_path": "/opt/legacy/libcrypto.so.1.1",
        "pod_uid": POD["d"],
        "container_id": CONTAINER["d"],
    }
    identity_e = {
        "language": "Python",
        "file_location": "services/mixed/algorithm.py",
        "line_number": 30,
        "library_path": "/opt/mixed/libcrypto.so.3",
        "pod_uid": POD["e"],
        "container_id": CONTAINER["e"],
    }
    identity_k = {
        "language": "Go",
        "file_location": "services/idle/keygen.go",
        "line_number": 15,
        "library_path": "/opt/k/libcrypto.so.3",
        "pod_uid": POD["k"],
        "container_id": CONTAINER["k"],
    }
    identity_j = {
        "language": "Python",
        "file_location": "services/unversioned/keygen.py",
        "line_number": 12,
        "library_path": "/opt/nover/libcrypto.so.3",
        "pod_uid": POD["j"],
        "container_id": CONTAINER["j"],
    }
    identity_n = {
        "language": "Python",
        "file_location": "services/workload_only/keygen.py",
        "line_number": 8,
        "pod_uid": POD["n"],
        "container_id": CONTAINER["n"],
    }
    identity_weird = {
        "language": "Python",
        "file_location": "services/rolling/keygen.py",
        "line_number": 18,
        "library_path": "/opt/weird/libcrypto.so.3",
        "pod_uid": POD["weird"],
        "container_id": CONTAINER["weird"],
    }

    components = [
        component("static-rsa-pod-a", "RSA", "3.0.2", identity_a, crypto=True),
        component("static-ec-pod-b", "EC", "3.0.2", identity_b),
        component("static-rsa-pod-d", "RSA", "1.1.1", identity_d),
        component("static-rsa-pod-e", "RSA", "3.0.2", identity_e),
        component(
            "static-rsa-ambig-1",
            "RSA",
            None,
            {
                "language": "Python",
                "file_location": "services/ambiguous/a.py",
                "line_number": 4,
                "library_path": "/opt/ambig/libcrypto.so.3",
            },
        ),
        component(
            "static-rsa-ambig-2",
            "RSA",
            None,
            {
                "language": "Java",
                "file_location": "services/ambiguous/B.java",
                "line_number": 7,
                "library_path": "/opt/ambig/libcrypto.so.3",
            },
        ),
        component(
            "static-rsa-shared-lib",
            "RSA",
            "3.0.2",
            {
                "language": "Python",
                "file_location": "services/shared/keygen.py",
                "line_number": 11,
                "library_path": "/opt/shared/libcrypto.so.3",
            },
        ),
        component(
            "static-rsa-nometa",
            "RSA",
            "3.0.2",
            {
                "language": "Python",
                "file_location": "services/missing_metadata/keygen.py",
                "line_number": 6,
            },
        ),
        component(
            "static-rsa-host",
            "RSA",
            "3.0.2",
            {
                "language": "C",
                "file_location": "host/openssl_client.c",
                "line_number": 25,
                "library_path": "/lib/x86_64-linux-gnu/libcrypto.so.3",
            },
        ),
        component("static-rsa-pod-k", "RSA", "3.0.2", identity_k),
        component("static-rsa-version-unknown", "RSA", None, identity_j),
        component("static-rsa-pod-n", "RSA", "3.0.2", identity_n),
        component("static-rsa-incomparable", "RSA", "rolling", identity_weird),
    ]
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:00000000-0000-4000-8000-000000000003",
        "metadata": {
            "timestamp": FIXTURE_TIMESTAMP,
            "tools": [{"vendor": "QFense", "name": "phase3-controlled-fixture"}],
        },
        "components": components,
    }


def runtime_record(
    ref,
    algorithm,
    path,
    version,
    pod_key,
    process,
    timestamp,
    event_id,
    dev=None,
    ino=None,
    container=None,
    source="kubernetes-core-agent",
    namespace="default",
    pod_name=None,
):
    record = {
        "kind": "runtime_observation",
        "observation_ref": ref,
        "library_path": path,
        "pod_uid": POD.get(pod_key, "UNRESOLVED") if pod_key else "UNRESOLVED",
        "container_id": CONTAINER.get(pod_key, "UNRESOLVED")
        if pod_key
        else "UNRESOLVED",
        "container": container or (CONTAINER[pod_key][:12] if pod_key else "Host Process"),
        "namespace": namespace,
        "pod_name": pod_name or (f"fixture-{pod_key}" if pod_key else "UNRESOLVED"),
        "node": "qfense",
        "process_identity": process,
        "pid": int(process.split(":", 1)[0]),
        "timestamp_monotonic_ns": timestamp,
        "event_ids": [event_id],
        "actions": ["Keygen Success"],
        "operation_count": 1,
        "source": source,
        "agent_instance": "phase3-fixture",
    }
    if algorithm is not None:
        record["algorithm"] = algorithm
    if version is not None:
        record["library_version"] = version
    if dev is not None:
        record["library_dev"] = dev
    if ino is not None:
        record["library_ino"] = ino
    return record


def controlled_runtime():
    return [
        runtime_record(
            "obs-pod-a",
            "RSA",
            "/usr/lib/x86_64-linux-gnu/libcrypto.so.3",
            "3.0.2",
            "a",
            "1000:111111111",
            1000,
            "evt-pod-a",
            110,
            575783,
        ),
        runtime_record(
            "obs-pod-d",
            "RSA",
            "/opt/legacy/libcrypto.so.1.1",
            "3.0.2",
            "d",
            "2000:222222222",
            1100,
            "evt-pod-d",
            120,
            600001,
        ),
        runtime_record(
            "obs-pod-e",
            "EC",
            "/opt/mixed/libcrypto.so.3",
            "3.0.2",
            "e",
            "3000:333333333",
            1200,
            "evt-pod-e",
            130,
            600002,
        ),
        runtime_record(
            "obs-pod-f",
            "RSA",
            "/opt/ambig/libcrypto.so.3",
            None,
            "f",
            "4000:444444444",
            1300,
            "evt-pod-f",
            140,
            600003,
        ),
        runtime_record(
            "obs-pod-g",
            "RSA",
            "/opt/nometa/libcrypto.so.3",
            None,
            "g",
            "5000:555555555",
            1400,
            "evt-pod-g",
            150,
            600004,
        ),
        runtime_record(
            "obs-pod-h",
            "RSA",
            "/opt/shared/libcrypto.so.3",
            "3.0.2",
            "h",
            "6000:666666666",
            1500,
            "evt-pod-h",
            160,
            600005,
        ),
        runtime_record(
            "obs-pod-i",
            "RSA",
            "/opt/shared/libcrypto.so.3",
            "3.0.2",
            "i",
            "7000:777777777",
            1600,
            "evt-pod-i",
            170,
            600006,
        ),
        runtime_record(
            "obs-host",
            "RSA",
            "/lib/x86_64-linux-gnu/libcrypto.so.3",
            "3.0.2",
            None,
            "8000:888888888",
            1700,
            "evt-host",
            64768,
            402806,
            container="Host Process",
            source="host-core-agent",
            namespace="UNRESOLVED",
            pod_name="UNRESOLVED",
        ),
        runtime_record(
            "obs-pod-j",
            "RSA",
            "/opt/nover/libcrypto.so.3",
            None,
            "j",
            "9000:999999999",
            1800,
            "evt-pod-j",
            180,
            600007,
        ),
        runtime_record(
            "obs-pod-n",
            "RSA",
            "/opt/n/libcrypto.so.3",
            "3.0.2",
            "n",
            "10000:101010101",
            1900,
            "evt-pod-n",
            190,
            600008,
        ),
        runtime_record(
            "obs-pod-weird",
            "RSA",
            "/opt/weird/libcrypto.so.3",
            "nightly",
            "weird",
            "11000:111111111",
            2000,
            "evt-pod-weird",
            200,
            600009,
        ),
        runtime_record(
            "obs-pod-c",
            "ML-KEM",
            "/opt/pqc/liboqs.so",
            "0.12.0",
            "c",
            "12000:121212121",
            2000,
            "evt-pod-c",
            210,
            600010,
        ),
        runtime_record(
            "obs-missing-algo",
            None,
            "/opt/m/libcrypto.so.3",
            None,
            "m",
            "13000:131313131",
            2000,
            "evt-missing-algo",
            220,
            600011,
        ),
        runtime_record(
            "obs-pod-k-outside",
            "RSA",
            "/opt/k/libcrypto.so.3",
            "3.0.2",
            "k",
            "14000:141414141",
            500,
            "evt-pod-k-outside",
            230,
            600012,
        ),
    ]


def controlled_ground_truth():
    pairs = [
        {"static_ref": "static-rsa-pod-a", "runtime_ref": "obs-pod-a"},
        {"static_ref": "static-rsa-pod-d", "runtime_ref": "obs-pod-d"},
        {"static_ref": "static-rsa-pod-e", "runtime_ref": "obs-pod-e"},
        {"static_ref": "static-rsa-shared-lib", "runtime_ref": "obs-pod-h"},
        {"static_ref": "static-rsa-shared-lib", "runtime_ref": "obs-pod-i"},
        {"static_ref": "static-rsa-host", "runtime_ref": "obs-host"},
        {"static_ref": "static-rsa-version-unknown", "runtime_ref": "obs-pod-j"},
        {"static_ref": "static-rsa-pod-n", "runtime_ref": "obs-pod-n"},
        {
            "static_ref": "static-rsa-incomparable",
            "runtime_ref": "obs-pod-weird",
        },
    ]
    static_drift = {
        "static-rsa-pod-a": "MATCHED",
        "static-ec-pod-b": "STATIC_ONLY",
        "static-rsa-pod-d": "VERSION_MISMATCH",
        "static-rsa-pod-e": "ALGORITHM_MISMATCH",
        "static-rsa-ambig-1": "UNRESOLVED",
        "static-rsa-ambig-2": "UNRESOLVED",
        "static-rsa-shared-lib": "MATCHED",
        "static-rsa-nometa": "UNRESOLVED",
        "static-rsa-host": "MATCHED",
        "static-rsa-pod-k": "STATIC_ONLY",
        "static-rsa-version-unknown": "MATCHED",
        "static-rsa-pod-n": "MATCHED",
        "static-rsa-incomparable": "UNRESOLVED",
    }
    runtime_drift = {
        "obs-pod-a": "MATCHED",
        "obs-pod-d": "VERSION_MISMATCH",
        "obs-pod-e": "ALGORITHM_MISMATCH",
        "obs-pod-f": "UNRESOLVED",
        "obs-pod-g": "UNRESOLVED",
        "obs-pod-h": "MATCHED",
        "obs-pod-i": "MATCHED",
        "obs-host": "MATCHED",
        "obs-pod-j": "MATCHED",
        "obs-pod-n": "MATCHED",
        "obs-pod-weird": "UNRESOLVED",
        "obs-pod-c": "RUNTIME_ONLY",
        "obs-missing-algo": "UNRESOLVED",
    }
    return {
        "pairs": pairs,
        "static_drift": static_drift,
        "runtime_drift": runtime_drift,
        "notes": (
            "The current scanner has no versions or runtime identity. This "
            "controlled dataset adds optional CycloneDX properties so that "
            "matching, mismatch and ambiguity behavior can be evaluated."
        ),
    }


def baseline_runtime_events():
    def event(
        event_id,
        pid,
        start,
        library_id,
        library_path,
        library_dev,
        library_ino,
        container,
        container_id,
        pod_uid,
        timestamp,
        source,
    ):
        return {
            "schema_version": "1.1",
            "event_id": event_id,
            "event_type": 2,
            "action": "Keygen Success",
            "pid": pid,
            "tgid": pid,
            "tid": pid,
            "proc": "openssl",
            "algo": "RSA",
            "timestamp_monotonic_ns": timestamp,
            "clock_domain": "monotonic",
            "source": source,
            "node": "qfense",
            "agent_instance": "phase3-baseline",
            "process_start_time_ns": start,
            "process_identity": f"{pid}:{start}",
            "library_id": library_id,
            "library_path": library_path,
            "library_dev": library_dev,
            "library_ino": library_ino,
            "container": container,
            "container_id": container_id,
            "pod_uid": pod_uid,
            "namespace": "UNRESOLVED",
            "pod_name": "UNRESOLVED",
        }

    return [
        event(
            "evt-baseline-host",
            1000,
            111111111,
            1,
            "/lib/x86_64-linux-gnu/libcrypto.so.3",
            64768,
            402806,
            "Host Process",
            "UNRESOLVED",
            "UNRESOLVED",
            1000,
            "host-core-agent",
        ),
        event(
            "evt-baseline-pod1",
            2000,
            222222222,
            2,
            "/usr/lib/x86_64-linux-gnu/libcrypto.so.3",
            110,
            575783,
            "aaaaaaaaaaaa",
            CONTAINER["a"],
            POD["a"],
            2000,
            "kubernetes-core-agent",
        ),
        event(
            "evt-baseline-pod2",
            3000,
            333333333,
            3,
            "/opt/lib/libcrypto.so.3",
            108,
            692359,
            "bbbbbbbbbbbb",
            CONTAINER["b"],
            POD["b"],
            3000,
            "kubernetes-core-agent",
        ),
    ]


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--scanner",
        default=str(DEFAULT_SCANNER),
        help="path to QFense-CBOM-Scanner.py (not required if baseline exists)",
    )
    args = parser.parse_args(argv)

    FIXTURES.mkdir(parents=True, exist_ok=True)
    baseline_static(args.scanner)
    write_json(FIXTURES / "static_enriched.json", enriched_static())
    write_jsonl(FIXTURES / "runtime_controlled.jsonl", controlled_runtime())
    write_json(
        FIXTURES / "ground_truth_controlled.json", controlled_ground_truth()
    )
    write_jsonl(FIXTURES / "runtime_baseline.jsonl", baseline_runtime_events())

    baseline_path = FIXTURES / "static_scanner_baseline.json"
    baseline_refs = []
    if baseline_path.exists():
        baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
        baseline_refs = [
            item.get("bom-ref")
            for item in baseline.get("components", [])
            if item.get("bom-ref")
        ]
    write_json(
        FIXTURES / "ground_truth_baseline.json",
        {
            "pairs": [],
            "static_drift": {
                reference: "UNRESOLVED" for reference in baseline_refs
            },
            "notes": (
                "The scanner output has algorithm names and source locations "
                "but no versions or runtime identity. No honest static/runtime "
                "pair exists."
            ),
        },
    )
    print(f"fixtures written under {FIXTURES}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
