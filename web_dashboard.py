#!/usr/bin/env python3
"""QFense control plane.

Phase 1 adds a strict, versioned event contract, idempotent persistence keyed by
``event_id``, additive SQLite migrations, bounded per-client SSE fan-out, and an
official CycloneDX 1.7 schema-valid CBOM export.

Existing API paths and response shapes remain backward compatible. Unversioned
events from pre-Phase-1 agents remain accepted as legacy events and are stored
with ``schema_version = "0"``. Event-time ``cgroup_id`` is preserved through
ingestion, SQLite, the duplicate archive and the read API.
"""

import datetime
import json
import os
import queue
import sqlite3
import threading

from flask import Flask, Response, jsonify, render_template, request

import cbom
from qfense_schema import EventValidationError, LEGACY_SCHEMA_VERSION, validate_event

app = Flask(__name__)
DB_FILE = os.environ.get("QFENSE_DB", "qfense.db")
SSE_QUEUE_SIZE = int(os.environ.get("QFENSE_SSE_QUEUE_SIZE", "100"))
SSE_HEARTBEAT_SECONDS = float(os.environ.get("QFENSE_SSE_HEARTBEAT", "15"))

BASE_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    observed_at TEXT, pid INTEGER, cgroup_id INTEGER, process_name TEXT,
    container_id TEXT, event_type INTEGER, action TEXT,
    algorithm TEXT, risk TEXT, reason TEXT,
    event_id TEXT, timestamp_monotonic_ns INTEGER, clock_domain TEXT,
    source TEXT, node TEXT, agent_instance TEXT,
    schema_version TEXT, operation_id TEXT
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

# Columns added by Phase 1.
PHASE1_COLUMNS = {
    "schema_version": "TEXT",
    "operation_id": "TEXT",
}

# Columns added by Phase 2. They describe the process, library object and
# workload identity observed at event time. Unknown values stay NULL or
# 'UNRESOLVED'; the schema forbids guessing.
PHASE2_COLUMNS = {
    "tgid": "INTEGER",
    "tid": "INTEGER",
    "process_start_time_ns": "INTEGER",
    "process_identity": "TEXT",
    "library_id": "INTEGER",
    "library_path": "TEXT",
    "library_dev": "INTEGER",
    "library_ino": "INTEGER",
    "container_full_id": "TEXT",
    "pod_uid": "TEXT",
    "namespace": "TEXT",
    "pod_name": "TEXT",
}

EVENT_COLUMNS = (
    "observed_at",
    "pid",
    "cgroup_id",
    "process_name",
    "container_id",
    "event_type",
    "action",
    "algorithm",
    "risk",
    "reason",
    "event_id",
    "timestamp_monotonic_ns",
    "clock_domain",
    "source",
    "node",
    "agent_instance",
    "schema_version",
    "operation_id",
    "tgid",
    "tid",
    "process_start_time_ns",
    "process_identity",
    "library_id",
    "library_path",
    "library_dev",
    "library_ino",
    "container_full_id",
    "pod_uid",
    "namespace",
    "pod_name",
)

ARCHIVE_SCHEMA = """
CREATE TABLE IF NOT EXISTS events_dedup_archive (
    archive_id INTEGER PRIMARY KEY AUTOINCREMENT,
    archived_at TEXT NOT NULL,
    original_id INTEGER,
    observed_at TEXT, pid INTEGER, cgroup_id INTEGER, process_name TEXT,
    container_id TEXT, event_type INTEGER, action TEXT,
    algorithm TEXT, risk TEXT, reason TEXT,
    event_id TEXT, timestamp_monotonic_ns INTEGER, clock_domain TEXT,
    source TEXT, node TEXT, agent_instance TEXT,
    schema_version TEXT, operation_id TEXT,
    tgid INTEGER, tid INTEGER, process_start_time_ns INTEGER,
    process_identity TEXT, library_id INTEGER, library_path TEXT,
    library_dev INTEGER, library_ino INTEGER, container_full_id TEXT,
    pod_uid TEXT, namespace TEXT, pod_name TEXT
)
"""

MIGRATION_TABLE_SCHEMA = """
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at TEXT NOT NULL,
    description TEXT NOT NULL
)
"""


def _utc_now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat().replace(
        "+00:00", "Z"
    )


def _table_columns(conn, table):
    return {row[1] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()}


def _column_names(conn):
    return _table_columns(conn, "events")


def _migrate_provenance(conn):
    existing = _column_names(conn)
    for name, declaration in PROVENANCE_COLUMNS.items():
        if name not in existing:
            conn.execute(f"ALTER TABLE events ADD COLUMN {name} {declaration}")


def _migrate_phase1_columns(conn):
    existing = _column_names(conn)
    for name, declaration in PHASE1_COLUMNS.items():
        if name not in existing:
            conn.execute(f"ALTER TABLE events ADD COLUMN {name} {declaration}")


def _migrate_cgroup_id(conn):
    """Add event-time ``cgroup_id`` to the live table and the dedup archive.

    The agent records ``bpf_get_current_cgroup_id()`` at event time. Older
    databases and archive rows predate the column; they keep NULL rather than a
    guessed value so consumers can distinguish "unknown" from a real cgroup.
    """
    conn.execute(ARCHIVE_SCHEMA)
    for table in ("events", "events_dedup_archive"):
        if "cgroup_id" not in _table_columns(conn, table):
            conn.execute(f"ALTER TABLE {table} ADD COLUMN cgroup_id INTEGER")


def _migrate_phase2_columns(conn):
    """Add Phase 2 process, library and workload identity columns.

    Existing rows keep NULL for every new column. The migration never
    back-fills a container, pod or library identity from the current process
    table, because that would invent event-time evidence.
    """
    conn.execute(ARCHIVE_SCHEMA)
    for table in ("events", "events_dedup_archive"):
        existing = _table_columns(conn, table)
        for name, declaration in PHASE2_COLUMNS.items():
            if name not in existing:
                conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {declaration}")


def _migrate_event_id_uniqueness(conn):
    """Archive duplicate event_ids, then enforce uniqueness additively.

    Existing duplicate rows are moved to ``events_dedup_archive`` rather than
    deleted. The earliest row for each event_id remains in ``events``. Rows
    without an event_id are left alone because they cannot be deduplicated.
    """
    conn.execute(ARCHIVE_SCHEMA)
    # Only copy columns that already exist so this migration also works for a
    # database that stopped at version 2, before ``cgroup_id`` was added.
    existing = _column_names(conn) & _table_columns(conn, "events_dedup_archive")
    columns = ", ".join(name for name in EVENT_COLUMNS if name in existing)
    duplicate_predicate = """
        event_id IS NOT NULL AND event_id <> ''
        AND EXISTS (
            SELECT 1 FROM events earlier
            WHERE earlier.event_id = events.event_id
              AND earlier.id < events.id
        )
    """
    conn.execute(
        f"""
        INSERT INTO events_dedup_archive (archived_at, original_id, {columns})
        SELECT ?, id, {columns} FROM events
        WHERE {duplicate_predicate}
        """,
        (_utc_now(),),
    )
    conn.execute(f"DELETE FROM events WHERE {duplicate_predicate}")
    conn.execute(
        """
        CREATE UNIQUE INDEX IF NOT EXISTS ux_events_event_id
        ON events(event_id)
        WHERE event_id IS NOT NULL AND event_id <> ''
        """
    )


MIGRATIONS = (
    (1, "phase0 provenance columns", _migrate_provenance),
    (2, "phase1 schema metadata columns", _migrate_phase1_columns),
    (3, "phase1 event_id uniqueness with duplicate archive", _migrate_event_id_uniqueness),
    (4, "phase1 event-time cgroup_id persistence", _migrate_cgroup_id),
    (5, "phase2 process, library and workload identity columns", _migrate_phase2_columns),
)


# --- Database Setup ---
def init_db(db_path=None):
    path = db_path or DB_FILE
    conn = sqlite3.connect(path, timeout=10.0)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=5000")
    conn.execute(BASE_SCHEMA)
    conn.execute(MIGRATION_TABLE_SCHEMA)

    applied = {
        row[0] for row in conn.execute("SELECT version FROM schema_migrations")
    }
    for version, description, migration in MIGRATIONS:
        if version in applied:
            continue
        with conn:
            migration(conn)
            conn.execute(
                "INSERT INTO schema_migrations (version, applied_at, description) "
                "VALUES (?, ?, ?)",
                (version, _utc_now(), description),
            )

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
    """Persist one event; return True only when a new row was inserted.

    The partial unique index on event_id makes retries idempotent. A duplicate
    is reported as success by the API so a bridge can safely retry after a lost
    response.
    """
    path = db_path or DB_FILE
    conn = sqlite3.connect(path, timeout=10.0)
    conn.execute("PRAGMA busy_timeout=5000")
    try:
        row = {column: payload.get(column) for column in EVENT_COLUMNS}
        row["observed_at"] = payload.get("observed_at") or _utc_now()
        # The in-process/SSE payload uses the historical short names while
        # SQLite uses the full column names. Accept either shape.
        if row["process_name"] is None:
            row["process_name"] = payload.get("proc")
        if row["container_id"] is None:
            row["container_id"] = payload.get("container")
        if row["algorithm"] is None:
            row["algorithm"] = payload.get("algo")
        cursor = conn.execute(
            f"""
            INSERT OR IGNORE INTO events ({", ".join(EVENT_COLUMNS)})
            VALUES ({", ".join("?" for _ in EVENT_COLUMNS)})
            """,
            tuple(row[column] for column in EVENT_COLUMNS),
        )
        inserted = cursor.rowcount == 1
        conn.commit()
    finally:
        conn.close()
    return inserted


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


# --- SSE fan-out ---
class ClientSubscription:
    """One bounded SSE client queue."""

    def __init__(self, maxsize):
        self.queue = queue.Queue(maxsize=maxsize)
        self.dropped = 0
        self.closed = False


class EventBus:
    """Fan out events to independent bounded per-client queues.

    A slow client loses its oldest queued event instead of growing memory
    without bound or blocking ingestion for every other client.
    """

    def __init__(self, maxsize=100):
        if maxsize <= 0:
            raise ValueError("maxsize must be positive")
        self.maxsize = maxsize
        self._subscribers = set()
        self._lock = threading.Lock()

    def subscribe(self):
        subscription = ClientSubscription(self.maxsize)
        with self._lock:
            self._subscribers.add(subscription)
        return subscription

    def unsubscribe(self, subscription):
        with self._lock:
            self._subscribers.discard(subscription)
        subscription.closed = True

    def publish(self, event):
        with self._lock:
            subscribers = list(self._subscribers)
        dropped = 0
        for subscription in subscribers:
            if subscription.closed:
                continue
            try:
                subscription.queue.put_nowait(event)
            except queue.Full:
                try:
                    subscription.queue.get_nowait()
                except queue.Empty:
                    pass
                try:
                    subscription.queue.put_nowait(event)
                except queue.Full:
                    pass
                subscription.dropped += 1
                dropped += 1
        return dropped

    @property
    def subscriber_count(self):
        with self._lock:
            return len(self._subscribers)


event_bus = EventBus(SSE_QUEUE_SIZE)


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

    try:
        schema_version = validate_event(data)
    except EventValidationError as exc:
        return jsonify(exc.as_dict()), 400

    algo = data.get("algo", "Unknown")
    action = data.get("action", "Unknown")

    risk, reason = calculate_risk(algo, action)

    payload = {
        "pid": data.get("pid"),
        "cgroup_id": _optional_int(data.get("cgroup_id")),
        "proc": data.get("proc"),
        "algo": algo,
        "event_type": data.get("event_type"),
        "action": action,
        "container": data.get("container") or "UNRESOLVED",
        "container_full_id": data.get("container_id"),
        "risk": risk,
        "reason": reason,
        # Provenance is preserved verbatim, never invented.
        "event_id": data.get("event_id"),
        "timestamp_monotonic_ns": _optional_int(data.get("timestamp_monotonic_ns")),
        "clock_domain": data.get("clock_domain"),
        "source": data.get("source"),
        "node": data.get("node"),
        "agent_instance": data.get("agent_instance"),
        "schema_version": schema_version,
        "operation_id": data.get("operation_id"),
        # Phase 2 identity. Missing values become NULL, never a guess.
        "tgid": _optional_int(data.get("tgid")),
        "tid": _optional_int(data.get("tid")),
        "process_start_time_ns": _optional_int(
            data.get("process_start_time_ns")
        ),
        "process_identity": data.get("process_identity"),
        "library_id": _optional_int(data.get("library_id")),
        "library_path": data.get("library_path"),
        "library_dev": _optional_int(data.get("library_dev")),
        "library_ino": _optional_int(data.get("library_ino")),
        "pod_uid": data.get("pod_uid"),
        "namespace": data.get("namespace"),
        "pod_name": data.get("pod_name"),
    }
    inserted = save_event_to_db(payload)
    if inserted:
        event_bus.publish(payload)
    return (
        jsonify(
            {
                "status": "success",
                "event_id": payload["event_id"],
                "duplicate": not inserted,
            }
        ),
        200,
    )


@app.route("/stream")
def stream():
    def event_stream():
        subscription = event_bus.subscribe()
        heartbeat = float(
            os.environ.get("QFENSE_SSE_HEARTBEAT", SSE_HEARTBEAT_SECONDS)
        )
        try:
            # Send headers immediately so clients know the subscription is live.
            yield ": connected\n\n"
            while not subscription.closed:
                try:
                    data = subscription.queue.get(timeout=heartbeat)
                except queue.Empty:
                    yield ": keep-alive\n\n"
                    continue
                yield f"data: {json.dumps(data)}\n\n"
        finally:
            event_bus.unsubscribe(subscription)

    response = Response(event_stream(), mimetype="text/event-stream")
    response.headers["Cache-Control"] = "no-cache"
    response.headers["X-Accel-Buffering"] = "no"
    return response


@app.route("/export-cbom")
def export_cbom():
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row
    rows = conn.execute(
        "SELECT * FROM events WHERE action = 'Keygen Success' ORDER BY id DESC LIMIT 50"
    ).fetchall()
    conn.close()

    document = cbom.build_cbom(rows)
    try:
        cbom.validate_cbom(document)
    except Exception as exc:
        return (
            jsonify(
                {
                    "status": "error",
                    "error": "generated CBOM failed CycloneDX 1.7 validation",
                    "detail": str(exc),
                }
            ),
            500,
        )

    return Response(
        json.dumps(document, indent=2),
        mimetype="application/json",
        headers={"Content-Disposition": "attachment;filename=qfense_cbom.json"},
    )


init_db()

if __name__ == "__main__":
    print("[*] Starting QFense Control Plane on port 5000...")
    app.run(host="0.0.0.0", port=5000, threaded=True)
