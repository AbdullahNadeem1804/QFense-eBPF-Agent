#!/usr/bin/env python3
"""QFense control plane.

Phase 0 adds additive provenance columns (event_id, monotonic timestamp,
clock domain, source, node, agent instance) and rejects non-object JSON.
The existing API paths and response shape remain backward compatible.

Known Phase 0 baseline defect: the CycloneDX exporter is unchanged and its
algorithmFamily values do not validate against the official CycloneDX 1.7
schema. That is tracked for Phase 1 and is not hidden here.
"""

import datetime
import json
import os
import queue
import sqlite3

import jsonschema
from flask import Flask, Response, jsonify, render_template, request

app = Flask(__name__)
event_queue = queue.Queue()
DB_FILE = os.environ.get("QFENSE_DB", "qfense.db")

BASE_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    observed_at TEXT, pid INTEGER, process_name TEXT,
    container_id TEXT, event_type INTEGER, action TEXT,
    algorithm TEXT, risk TEXT, reason TEXT,
    event_id TEXT, timestamp_monotonic_ns INTEGER, clock_domain TEXT,
    source TEXT, node TEXT, agent_instance TEXT
)
"""

# Columns added by Phase 0. Existing databases are migrated in place.
PROVENANCE_COLUMNS = {
    "event_id": "TEXT",
    "timestamp_monotonic_ns": "INTEGER",
    "clock_domain": "TEXT",
    "source": "TEXT",
    "node": "TEXT",
    "agent_instance": "TEXT",
}


# --- Database Setup ---
def init_db(db_path=None):
    path = db_path or DB_FILE
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute(BASE_SCHEMA)

    existing = {
        row[1] for row in conn.execute("PRAGMA table_info(events)").fetchall()
    }
    for name, declaration in PROVENANCE_COLUMNS.items():
        if name not in existing:
            conn.execute(f"ALTER TABLE events ADD COLUMN {name} {declaration}")

    conn.commit()
    conn.close()
    return path


def _optional_int(value):
    if value is None:
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def save_event_to_db(payload, db_path=None):
    path = db_path or DB_FILE
    conn = sqlite3.connect(path)
    conn.execute(
        """
        INSERT INTO events (
            observed_at, pid, process_name, container_id, event_type, action,
            algorithm, risk, reason, event_id, timestamp_monotonic_ns,
            clock_domain, source, node, agent_instance
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            datetime.datetime.utcnow().isoformat() + "Z",
            payload.get("pid"),
            payload.get("proc"),
            payload.get("container"),
            payload.get("event_type"),
            payload.get("action"),
            payload.get("algo"),
            payload.get("risk", "INFO"),
            payload.get("reason", ""),
            payload.get("event_id"),
            _optional_int(payload.get("timestamp_monotonic_ns")),
            payload.get("clock_domain"),
            payload.get("source"),
            payload.get("node"),
            payload.get("agent_instance"),
        ),
    )
    conn.commit()
    conn.close()


# --- Risk Engine ---
def calculate_risk(algo, action):
    algo_upper = str(algo).upper()
    if any(
        pqc in algo_upper
        for pqc in ["ML-KEM", "KYBER", "ML-DSA", "DILITHIUM", "SLH-DSA", "FALCON"]
    ):
        return "PQC_OBSERVED", "Post-quantum family observed"
    if action == "Context Created":
        return "INFO", "Algorithm context requested (no key generated)"
    if action == "Keygen Failed":
        return "INFO", "Key generation failed"
    if action == "Keygen Started":
        if "RSA" in algo_upper:
            return "MEDIUM", "RSA keygen initiated"
        if any(ec in algo_upper for ec in ["EC", "X25519"]):
            return "MEDIUM", "EC keygen initiated"
    if action == "Keygen Success":
        if "RSA" in algo_upper:
            return "HIGH", "Quantum-vulnerable RSA key generated"
        if any(ec in algo_upper for ec in ["EC", "X25519"]):
            return "MEDIUM", "Quantum-vulnerable EC key generated"
    return "INFO", f"Unclassified: {algo}"


# --- Flask Routes ---
@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/v1/events")
def get_events():
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row
    rows = conn.execute("SELECT * FROM events ORDER BY id DESC LIMIT 50").fetchall()
    conn.close()
    return jsonify([dict(row) for row in rows])


@app.route("/api/v1/ingest", methods=["POST"])
def ingest_event():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return (
            jsonify(
                {
                    "status": "error",
                    "error": "request body must be a JSON object",
                }
            ),
            400,
        )

    algo = data.get("algo", "Unknown")
    action = data.get("action", "Unknown")

    risk, reason = calculate_risk(algo, action)

    payload = {
        "pid": data.get("pid"),
        "proc": data.get("proc"),
        "algo": algo,
        "event_type": data.get("event_type"),
        "action": action,
        "container": data.get("container") or "UNRESOLVED",
        "risk": risk,
        "reason": reason,
        # Phase 0 provenance: preserved verbatim, never invented.
        "event_id": data.get("event_id"),
        "timestamp_monotonic_ns": _optional_int(data.get("timestamp_monotonic_ns")),
        "clock_domain": data.get("clock_domain"),
        "source": data.get("source"),
        "node": data.get("node"),
        "agent_instance": data.get("agent_instance"),
    }
    save_event_to_db(payload)
    event_queue.put(payload)
    return jsonify({"status": "success"}), 200


@app.route("/stream")
def stream():
    def event_stream():
        while True:
            data = event_queue.get()
            yield f"data: {json.dumps(data)}\n\n"

    return Response(event_stream(), mimetype="text/event-stream")


@app.route("/export-cbom")
def export_cbom():
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row
    rows = conn.execute(
        "SELECT * FROM events WHERE action = 'Keygen Success' ORDER BY id DESC LIMIT 50"
    ).fetchall()
    conn.close()

    components = []
    for row in rows:
        # Don't fake key length if we don't have it.
        components.append(
            {
                "type": "cryptographic-asset",
                "name": f"process-{row['pid']}-cgroup-{row['container_id']}",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {"algorithmFamily": row["algorithm"]},
                },
            }
        )
    cbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "metadata": {
            "timestamp": datetime.datetime.utcnow().isoformat() + "Z",
            "component": {"type": "application", "name": "QFense-eBPF-Agent"},
        },
        "components": components,
    }
    return Response(
        json.dumps(cbom, indent=2),
        mimetype="application/json",
        headers={"Content-Disposition": "attachment;filename=qfense_cbom.json"},
    )


init_db()

if __name__ == "__main__":
    print("[*] Starting QFense Control Plane on port 5000...")
    app.run(host="0.0.0.0", port=5000, threaded=True)
