#!/usr/bin/env python3
"""QFense control plane.

The Phase 1 contract, idempotent persistence keyed by ``event_id``, additive
SQLite migrations, bounded per-client SSE fan-out and the CycloneDX export are
preserved.  Phase 7 adds authentication, authorisation boundaries, CSRF
protection for cookie-authenticated requests, security headers, private file
permissions, database backup/recovery commands and graceful shutdown.

Security model (see ``docs/evidence/PHASE7.md``):

* Ingest and assessment use a bearer token.  The token is required for every
  remote client; loopback clients may omit it only when no token is configured,
  which keeps the local development workflow usable.
* The dashboard requires a password session for every client as soon as a
  password hash is configured.  Without a password hash, only loopback clients
  are served; the server refuses to bind a non-loopback address without
  authentication.
* Cookie-authenticated state changes require a synchroniser CSRF token.
"""

import argparse
import atexit
import datetime
import getpass
import json
import logging
import os
import queue
import secrets
import signal
import sqlite3
import sys
import threading
import time

from flask import (
    Flask,
    Response,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

import cbom
import qfense_security
import risk_engine
from qfense_schema import EventValidationError, LEGACY_SCHEMA_VERSION, validate_event

LOG = logging.getLogger("qfense.dashboard")
logging.basicConfig(
    level=os.environ.get("QFENSE_LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)

app = Flask(__name__)
_STARTUP_CONFIG = qfense_security.load_config()
app.secret_key = _STARTUP_CONFIG.secret_key
app.config.update(
    MAX_CONTENT_LENGTH=_STARTUP_CONFIG.max_content_length,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=_STARTUP_CONFIG.cookie_secure,
    SESSION_COOKIE_NAME="qfense_session",
    PERMANENT_SESSION_LIFETIME=datetime.timedelta(
        hours=_STARTUP_CONFIG.session_hours
    ),
)
if _STARTUP_CONFIG.trust_proxy:
    from werkzeug.middleware.proxy_fix import ProxyFix

    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

DB_FILE = os.environ.get("QFENSE_DB", "qfense.db")
SSE_QUEUE_SIZE = qfense_security.env_int("QFENSE_SSE_QUEUE_SIZE", 100)
SSE_HEARTBEAT_SECONDS = qfense_security.env_float("QFENSE_SSE_HEARTBEAT", 15.0)
SSE_MAX_CLIENTS = qfense_security.env_int("QFENSE_SSE_MAX_CLIENTS", 32)
INGEST_MAX_BODY = qfense_security.env_int(
    "QFENSE_MAX_CONTENT_LENGTH", 1024 * 1024
)

BASE_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    observed_at TEXT, pid INTEGER, cgroup_id INTEGER, process_name TEXT,
    container_id TEXT, event_type INTEGER, action TEXT,
    algorithm TEXT, risk TEXT, reason TEXT,
    event_id TEXT, timestamp_monotonic_ns INTEGER, clock_domain TEXT,
    source TEXT, node TEXT, agent_instance TEXT,
    schema_version TEXT, operation_id TEXT,
    assessment TEXT, assessment_version TEXT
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

# Columns added by Phase 4. They name the instrumentation adapter and the
# exact resolved symbol that produced the observation.
PHASE4_COLUMNS = {
    "implementation": "TEXT",
    "probe": "TEXT",
}

# Columns added by Phase 5. The full explainable assessment is stored as JSON.
PHASE5_COLUMNS = {
    "assessment": "TEXT",
    "assessment_version": "TEXT",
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
    "implementation",
    "probe",
    "assessment",
    "assessment_version",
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
    pod_uid TEXT, namespace TEXT, pod_name TEXT,
    implementation TEXT, probe TEXT,
    assessment TEXT, assessment_version TEXT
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


def _migrate_phase4_columns(conn):
    """Add Phase 4 adapter and probe provenance columns.

    Existing rows keep NULL: they were produced before an adapter reported this
    information, so back-filling would invent provenance.
    """
    conn.execute(ARCHIVE_SCHEMA)
    for table in ("events", "events_dedup_archive"):
        existing = _table_columns(conn, table)
        for name, declaration in PHASE4_COLUMNS.items():
            if name not in existing:
                conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {declaration}")


def _migrate_phase5_columns(conn):
    """Add the explainable assessment column without touching existing rows.

    Existing rows keep NULL. Recomputing an old assessment now would apply a
    newer ruleset to older evidence, which Phase 5 deliberately avoids.
    """
    conn.execute(ARCHIVE_SCHEMA)
    for table in ("events", "events_dedup_archive"):
        existing = _table_columns(conn, table)
        for name, declaration in PHASE5_COLUMNS.items():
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
    (6, "phase5 explainable risk assessment column", _migrate_phase5_columns),
    (7, "phase4 adapter and probe provenance columns", _migrate_phase4_columns),
)


# --- Database Setup ---
def _connect(path=None):
    conn = sqlite3.connect(path or DB_FILE, timeout=10.0)
    conn.execute("PRAGMA busy_timeout=5000")
    conn.execute("PRAGMA foreign_keys=ON")
    try:
        # Reject schema objects that try to run unsafe SQL at prepare time.
        conn.execute("PRAGMA trusted_schema=OFF")
    except sqlite3.DatabaseError:
        pass
    return conn


def _chmod_database_family(path):
    for suffix in ("", "-wal", "-shm"):
        candidate = f"{path}{suffix}"
        try:
            if os.path.exists(candidate):
                os.chmod(candidate, 0o600)
        except OSError:
            pass


def _backup_database(source_path, destination_path):
    qfense_security.secure_umask()
    destination_directory = os.path.dirname(os.path.abspath(destination_path))
    try:
        os.makedirs(destination_directory, exist_ok=True)
    except OSError as exc:
        raise sqlite3.OperationalError(
            f"cannot create backup directory: {exc}"
        ) from exc
    source = sqlite3.connect(source_path, timeout=10.0)
    try:
        destination = sqlite3.connect(destination_path)
        try:
            source.backup(destination)
            check = destination.execute("PRAGMA integrity_check").fetchone()
        finally:
            destination.close()
    finally:
        source.close()
    os.chmod(destination_path, 0o600)
    if not check or check[0] != "ok":
        raise sqlite3.DatabaseError(
            f"backup integrity check failed: {check[0] if check else 'no result'}"
        )
    return destination_path


def _pending_migrations(conn):
    try:
        applied = {
            row[0] for row in conn.execute("SELECT version FROM schema_migrations")
        }
    except sqlite3.Error:
        applied = set()
    return [item for item in MIGRATIONS if item[0] not in applied]


def init_db(db_path=None):
    path = db_path or DB_FILE
    qfense_security.secure_umask()
    exists = os.path.exists(path) and os.path.getsize(path) > 0
    conn = _connect(path)
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        pending = _pending_migrations(conn) if exists else list(MIGRATIONS)
        if exists and pending:
            stamp = datetime.datetime.now(datetime.timezone.utc).strftime(
                "%Y%m%dT%H%M%SZ"
            )
            backup_path = f"{path}.pre-migration-{stamp}.bak"
            try:
                _backup_database(path, backup_path)
                LOG.info("database backup before migration: %s", backup_path)
            except (sqlite3.Error, OSError) as exc:
                raise RuntimeError(
                    f"refusing to migrate without a backup: {exc}"
                ) from exc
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
    finally:
        conn.close()
    _chmod_database_family(path)
    return path


def backup_database(destination=None):
    """Create a consistent private backup using SQLite's online backup API."""
    destination = destination or os.environ.get(
        "QFENSE_BACKUP",
        f"qfense-backup-{datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')}.db",
    )
    return _backup_database(DB_FILE, destination)


def check_database(path=None):
    path = path or DB_FILE
    conn = sqlite3.connect(path, timeout=10.0)
    try:
        result = conn.execute("PRAGMA integrity_check").fetchone()
    finally:
        conn.close()
    return bool(result and result[0] == "ok"), result[0] if result else "no result"


def restore_database(source, destination=None):
    """Restore a verified backup over the live database.

    The current database is first copied aside with a timestamp so an operator
    can roll back a bad restore.  The process must be stopped first; the
    function intentionally does not coordinate with a running web worker.
    """
    destination = destination or DB_FILE
    source = os.path.abspath(source)
    destination = os.path.abspath(destination)
    if not os.path.isfile(source):
        raise FileNotFoundError(f"backup not found: {source}")
    ok, detail = check_database(source)
    if not ok:
        raise sqlite3.DatabaseError(f"backup integrity check failed: {detail}")

    qfense_security.secure_umask()
    if os.path.exists(destination):
        stamp = datetime.datetime.now(datetime.timezone.utc).strftime(
            "%Y%m%dT%H%M%SZ"
        )
        _backup_database(destination, f"{destination}.pre-restore-{stamp}.bak")

    temporary = f"{destination}.restore-{os.getpid()}.tmp"
    try:
        with open(source, "rb") as incoming, open(temporary, "wb") as outgoing:
            while True:
                chunk = incoming.read(1024 * 1024)
                if not chunk:
                    break
                outgoing.write(chunk)
            outgoing.flush()
            os.fsync(outgoing.fileno())
        os.replace(temporary, destination)
        os.chmod(destination, 0o600)
    except Exception:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise
    # Stale WAL/SHM files belong to the replaced database.
    for suffix in ("-wal", "-shm"):
        try:
            os.unlink(f"{destination}{suffix}")
        except FileNotFoundError:
            pass
    return destination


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
    conn = _connect(path)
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


# --- Risk Engine (Phase 5 adapter) ---
def calculate_risk(algo, action):
    """Backward-compatible projection of the evidence-aware assessment.

    Phase 5 replaced the old action/algorithm lookup with the versioned
    ``risk_engine``. This function keeps the historical two-value signature for
    callers that only want the short severity and reason. Full evidence,
    confidence, rule and recommendation detail is available through
    ``risk_engine.assess_event`` and the stored ``assessment`` column.
    """
    assessment = risk_engine.assess_event({"algo": algo, "action": action})
    return assessment["severity"], assessment["severity_reason"]


def _assessment_for_event(data):
    """Assess one validated raw event without modifying the event."""
    return risk_engine.assess_event(data)


def _event_row_for_api(row):
    """Return a row with the stored assessment decoded for API consumers."""
    item = dict(row)
    stored = item.get("assessment")
    if stored:
        try:
            item["assessment"] = json.loads(stored)
        except (TypeError, ValueError):
            # Keep the raw string visible rather than hiding a corrupt value.
            pass
    return item


# --- Authentication and request security ---
def security_config():
    return qfense_security.load_config()


def _wants_json():
    return (
        request.path.startswith("/api/")
        or request.path == "/stream"
        or request.accept_mimetypes.best == "application/json"
    )


def _error(status, message, **extra):
    body = {"status": "error", "error": message}
    body.update(extra)
    response = jsonify(body)
    response.status_code = status
    if status == 401:
        response.headers["WWW-Authenticate"] = 'Bearer realm="qfense"'
    return response


def _csrf_failure():
    if _wants_json():
        return _error(403, "CSRF token missing or invalid")
    return render_template("login.html", csrf_token=_csrf_token(),
                           error="Session expired. Please sign in again.",
                           next="/"), 403


def _csrf_token():
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


def _csrf_valid():
    expected = session.get("csrf_token") or ""
    provided = request.headers.get("X-CSRF-Token") or request.form.get(
        "csrf_token", ""
    )
    return qfense_security.tokens_equal(provided, expected)


def _session_valid(config):
    if not session.get("authenticated"):
        return False
    try:
        issued = float(session.get("auth_at", 0))
    except (TypeError, ValueError):
        issued = 0
    if issued <= 0 or (time.time() - issued) > config.session_hours * 3600:
        session.clear()
        return False
    return True


def _ingest_token_valid(config):
    provided = qfense_security.extract_token(request.headers)
    if config.ingest_token:
        return qfense_security.tokens_equal(provided, config.ingest_token)
    # No token configured: only a local development client may ingest.  This
    # keeps the loopback bridge workflow usable while failing closed as soon as
    # the dashboard is exposed on a network address.
    return qfense_security.is_loopback(request.remote_addr)


def _unauthorized(message):
    if _wants_json() or request.path == "/stream":
        return _error(401, message)
    return redirect(url_for("login", next=request.path))


def _authenticated_dashboard(config):
    if _session_valid(config):
        g.auth_kind = "session"
        return None
    if not config.password_hash and qfense_security.is_loopback(
        request.remote_addr
    ):
        g.auth_kind = "local"
        return None
    return _unauthorized("dashboard authentication required")


_PUBLIC_ENDPOINTS = {"login", "healthz", "readyz", "static"}
_INGEST_ENDPOINTS = {"ingest_event", "assess_observation"}


@app.before_request
def _enforce_security():
    config = security_config()
    g.security_config = config
    # Flask's MAX_CONTENT_LENGTH is enforced while parsing the body, but
    # ``get_json(silent=True)`` would convert that into a generic 400.  Check
    # the declared length first so an oversized request always gets 413.
    if (
        request.content_length is not None
        and request.content_length > config.max_content_length
    ):
        return _error(413, "request body is larger than the configured limit")
    if request.endpoint in _PUBLIC_ENDPOINTS or request.path.startswith("/static/"):
        return None
    if request.endpoint == "logout":
        return None
    if request.endpoint in _INGEST_ENDPOINTS:
        if _ingest_token_valid(config):
            g.auth_kind = "token"
            return None
        if _session_valid(config):
            if request.method in ("POST", "PUT", "PATCH", "DELETE") and not _csrf_valid():
                return _csrf_failure()
            g.auth_kind = "session"
            return None
        return _unauthorized("ingest authentication required")
    response = _authenticated_dashboard(config)
    if response is not None:
        return response
    if request.method in ("POST", "PUT", "PATCH", "DELETE") and not _csrf_valid():
        return _csrf_failure()
    return None


@app.after_request
def _security_headers(response):
    config = getattr(g, "security_config", None) or security_config()
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault(
        "Permissions-Policy", "geolocation=(), microphone=(), camera=()"
    )
    response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
    response.headers.setdefault("Cross-Origin-Resource-Policy", "same-origin")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; base-uri 'none'; object-src 'none'; "
        "frame-ancestors 'none'; form-action 'self'; img-src 'self' data:; "
        "style-src 'self'; script-src 'self'; connect-src 'self'",
    )
    if request.path.startswith("/static/"):
        response.headers.setdefault("Cache-Control", "public, max-age=300")
    else:
        response.headers.setdefault("Cache-Control", "no-store")
    if request.is_secure or config.cookie_secure:
        response.headers.setdefault(
            "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
        )
    return response


@app.errorhandler(413)
def _too_large(_exc):
    return _error(413, "request body is larger than the configured limit")


@app.errorhandler(404)
def _not_found(_exc):
    if _wants_json():
        return _error(404, "not found")
    return render_template("login.html", csrf_token=_csrf_token(),
                           error="Page not found.", next="/"), 404


@app.errorhandler(500)
def _internal_error(exc):
    LOG.exception("unhandled dashboard error: %s", exc)
    if _wants_json():
        return _error(500, "internal server error")
    return "internal server error\n", 500


# --- SSE fan-out ---
class EventBusFull(RuntimeError):
    """Raised when the configured subscriber bound is reached."""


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

    def __init__(self, maxsize=100, max_clients=0):
        if maxsize <= 0:
            raise ValueError("maxsize must be positive")
        self.maxsize = maxsize
        self.max_clients = max(0, int(max_clients))
        self._subscribers = set()
        self._lock = threading.Lock()

    def subscribe(self):
        subscription = ClientSubscription(self.maxsize)
        with self._lock:
            if self.max_clients and len(self._subscribers) >= self.max_clients:
                raise EventBusFull("too many SSE subscribers")
            self._subscribers.add(subscription)
        return subscription

    def unsubscribe(self, subscription):
        with self._lock:
            self._subscribers.discard(subscription)
        subscription.closed = True

    def close_all(self):
        with self._lock:
            subscribers = list(self._subscribers)
            self._subscribers.clear()
        for subscription in subscribers:
            subscription.closed = True
            try:
                while True:
                    subscription.queue.get_nowait()
            except queue.Empty:
                pass

    def publish(self, event):
        with self._lock:
            subscribers = list(self._subscribers)
        LOG.debug(
            "SSE publish event_id=%s subscribers=%d",
            (event or {}).get("event_id"),
            len(subscribers),
        )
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


event_bus = EventBus(SSE_QUEUE_SIZE, max_clients=SSE_MAX_CLIENTS)
atexit.register(event_bus.close_all)

_login_limiter = qfense_security.SlidingWindowLimiter(
    _STARTUP_CONFIG.login_max_attempts,
    _STARTUP_CONFIG.login_window_seconds,
)


# --- Flask Routes ---
@app.route("/")
def index():
    return render_template(
        "index.html",
        authenticated=bool(session.get("authenticated")),
        csrf_token=_csrf_token(),
    )


@app.route("/login", methods=["GET", "POST"])
def login():
    config = security_config()
    if not config.password_hash:
        # A loopback-only development server has no password; send the user to
        # the dashboard rather than presenting a login form that cannot work.
        if qfense_security.is_loopback(request.remote_addr):
            return redirect("/")
        return _error(503, "dashboard authentication is not configured")
    if _session_valid(config) and request.method == "GET":
        return redirect("/")
    if request.method == "GET":
        return render_template(
            "login.html",
            csrf_token=_csrf_token(),
            error=None,
            next=request.args.get("next", "/"),
        )

    # Login itself is CSRF-protected: the GET form issues a session token and
    # the POST must echo it.  This blocks login-CSRF without weakening the
    # unauthenticated GET that creates the session cookie in the first place.
    if not _csrf_valid():
        return _csrf_failure()

    client = request.remote_addr or "unknown"
    if not _login_limiter.allow(client):
        retry = _login_limiter.retry_after(client)
        response = render_template(
            "login.html",
            csrf_token=_csrf_token(),
            error="Too many failed attempts. Try again later.",
            next=request.form.get("next", "/"),
        )
        return response, 429, {"Retry-After": str(retry)}

    password = request.form.get("password", "")
    if not qfense_security.verify_dashboard_password(
        password, config.password_hash
    ):
        _login_limiter.record(client)
        LOG.warning("failed dashboard login from %s", client)
        return (
            render_template(
                "login.html",
                csrf_token=_csrf_token(),
                error="Invalid credentials.",
                next=request.form.get("next", "/"),
            ),
            401,
        )

    _login_limiter.reset(client)
    target = request.form.get("next") or "/"
    if not target.startswith("/") or target.startswith("//"):
        target = "/"
    session.clear()
    session.permanent = True
    session["authenticated"] = True
    session["auth_at"] = time.time()
    session["csrf_token"] = secrets.token_urlsafe(32)
    return redirect(target)


@app.route("/logout", methods=["POST"])
def logout():
    config = security_config()
    if not _session_valid(config):
        return _error(401, "not authenticated")
    if not _csrf_valid():
        return _csrf_failure()
    session.clear()
    return redirect("/login")


@app.route("/healthz")
def healthz():
    return jsonify({"status": "ok", "service": "qfense-dashboard"})


@app.route("/readyz")
def readyz():
    try:
        conn = sqlite3.connect(DB_FILE, timeout=2.0)
        try:
            conn.execute("SELECT 1 FROM events LIMIT 1").fetchone()
        finally:
            conn.close()
    except sqlite3.Error as exc:
        LOG.error("readiness check failed: %s", exc)
        return _error(503, "database not ready")
    return jsonify({"status": "ready"})


@app.route("/api/v1/events")
def get_events():
    try:
        limit = int(request.args.get("limit", "50"))
    except (TypeError, ValueError):
        return _error(400, "limit must be an integer")
    limit = max(1, min(limit, 500))
    try:
        conn = _connect()
        conn.row_factory = sqlite3.Row
        try:
            rows = conn.execute(
                "SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        finally:
            conn.close()
    except sqlite3.Error as exc:
        LOG.error("event query failed: %s", exc)
        return _error(503, "database unavailable")
    return jsonify([_event_row_for_api(row) for row in rows])


@app.route("/api/v1/risk/rules")
def get_risk_rules():
    """Expose the active rule catalogue, version and ruleset hash."""
    return jsonify(risk_engine.ruleset_manifest())


@app.route("/api/v1/assess", methods=["POST"])
def assess_observation():
    """Assess raw event(s) without persisting them.

    This is the separation boundary: the observation and ingest paths are
    unchanged, while callers can request an explanation for an event or an
    explicit event sequence. Verified key parameters are intentionally not
    accepted over HTTP; this endpoint cannot turn a network claim into
    ``key_parameters.verified = true``.
    """
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return _error(400, "request body must be a JSON object")

    raw_events = data.get("events")
    if raw_events is None:
        raw_events = [data]
    if not isinstance(raw_events, list) or not raw_events:
        return _error(400, "events must be a non-empty list of event objects")
    if len(raw_events) > 1000:
        return _error(400, "at most 1000 events may be assessed at once")

    for event in raw_events:
        if not isinstance(event, dict):
            return _error(400, "every entry in events must be an object")
        try:
            validate_event(event)
        except EventValidationError as exc:
            return jsonify(exc.as_dict()), 400

    try:
        assessment = risk_engine.assess_events(raw_events)
    except risk_engine.EvidenceError as exc:
        return _error(400, str(exc))

    return jsonify({"status": "success", "assessment": assessment})


@app.route("/api/v1/ingest", methods=["POST"])
def ingest_event():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return _error(400, "request body must be a JSON object")

    try:
        schema_version = validate_event(data)
    except EventValidationError as exc:
        return jsonify(exc.as_dict()), 400

    algo = data.get("algo", "Unknown")
    action = data.get("action", "Unknown")

    assessment = _assessment_for_event(data)
    risk = assessment["severity"]
    reason = assessment["severity_reason"]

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
        "assessment": json.dumps(assessment, sort_keys=True),
        "assessment_version": assessment["assessment_version"],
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
        # Phase 4 adapter and resolved probe symbol. Preserved verbatim.
        "implementation": data.get("implementation"),
        "probe": data.get("probe"),
    }
    try:
        inserted = save_event_to_db(payload)
    except sqlite3.Error as exc:
        LOG.error("event persistence failed: %s", exc)
        return _error(503, "database unavailable")
    if inserted:
        # SQLite stores the assessment as JSON text; SSE consumers get the
        # decoded document without a second parse on the client.
        stream_payload = dict(payload)
        stream_payload["assessment"] = assessment
        event_bus.publish(stream_payload)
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
    try:
        subscription = event_bus.subscribe()
    except EventBusFull:
        return _error(503, "too many SSE subscribers")
    LOG.debug("SSE subscribe count=%d", event_bus.subscriber_count)

    def event_stream():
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
    response.headers["Connection"] = "keep-alive"
    return response


@app.route("/export-cbom")
def export_cbom():
    try:
        conn = _connect()
        conn.row_factory = sqlite3.Row
        try:
            rows = conn.execute(
                "SELECT * FROM events WHERE action = 'Keygen Success' "
                "ORDER BY id DESC LIMIT 50"
            ).fetchall()
        finally:
            conn.close()
    except sqlite3.Error as exc:
        LOG.error("CBOM query failed: %s", exc)
        return _error(503, "database unavailable")

    document = cbom.build_cbom(rows)
    try:
        cbom.validate_cbom(document)
    except Exception as exc:
        LOG.error("generated CBOM failed validation: %s", exc)
        return _error(500, "generated CBOM failed CycloneDX 1.7 validation")

    return Response(
        json.dumps(document, indent=2),
        mimetype="application/json",
        headers={"Content-Disposition": "attachment;filename=qfense_cbom.json"},
    )


def _hash_password_cli():
    first = getpass.getpass("New dashboard password: ")
    second = getpass.getpass("Repeat password: ")
    if not first or first != second:
        print("passwords do not match or are empty", file=sys.stderr)
        return 2
    from werkzeug.security import generate_password_hash

    print(generate_password_hash(first))
    return 0


def build_parser():
    parser = argparse.ArgumentParser(description="QFense control plane")
    parser.add_argument(
        "--host",
        default=os.environ.get("QFENSE_HOST", "127.0.0.1"),
        help="Bind address (default: 127.0.0.1).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=qfense_security.env_int("QFENSE_PORT", 5000),
    )
    parser.add_argument(
        "--backup",
        nargs="?",
        const="",
        help="Write a consistent SQLite backup and exit. "
        "An optional destination path may be supplied.",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Run SQLite integrity_check and exit.",
    )
    parser.add_argument(
        "--restore",
        metavar="BACKUP",
        help="Restore BACKUP over QFENSE_DB after integrity checking it. "
        "Stop the dashboard first; the current database is backed up.",
    )
    parser.add_argument(
        "--hash-password",
        action="store_true",
        help="Prompt for a dashboard password and print its hash, then exit.",
    )
    parser.add_argument(
        "--init-token",
        action="store_true",
        help="Create a 0600 ingest token at QFENSE_INGEST_TOKEN_FILE and exit.",
    )
    parser.add_argument(
        "--allow-insecure-remote",
        action="store_true",
        help="Allow a non-loopback bind without configured authentication. "
        "Intended only for an isolated lab network.",
    )
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)

    if args.hash_password:
        return _hash_password_cli()
    if args.init_token:
        path = qfense_security.create_ingest_token()
        print(f"ingest token written to {path} (mode 0600)")
        return 0
    if args.check:
        ok, detail = check_database()
        print(f"database integrity: {detail}")
        return 0 if ok else 1
    if args.backup is not None:
        destination = args.backup or None
        path = backup_database(destination)
        print(f"backup written to {path} (mode 0600)")
        return 0
    if args.restore:
        try:
            path = restore_database(args.restore)
        except (OSError, sqlite3.Error) as exc:
            print(f"[FATAL] restore failed: {exc}", file=sys.stderr)
            return 1
        print(f"database restored from {args.restore} to {path}")
        return 0

    config = security_config()
    if not qfense_security.is_loopback(args.host):
        if not (config.password_hash and config.ingest_token):
            if not args.allow_insecure_remote:
                print(
                    "[FATAL] refusing a non-loopback bind without both "
                    "QFENSE_DASHBOARD_PASSWORD_HASH and QFENSE_INGEST_TOKEN. "
                    "Set QFENSE_ALLOW_INSECURE_REMOTE only for an isolated lab.",
                    file=sys.stderr,
                )
                return 2
            LOG.warning(
                "starting an unauthenticated non-loopback listener because "
                "--allow-insecure-remote was requested"
            )

    init_db()

    def _shutdown(signum, _frame):
        LOG.info("received signal %s, closing SSE subscribers", signum)
        event_bus.close_all()
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)

    LOG.info(
        "QFense control plane on %s:%s ingest_auth=%s dashboard_auth=%s "
        "db=%s",
        args.host,
        args.port,
        "token" if config.ingest_token else "loopback-only",
        "password" if config.password_hash else "loopback-only",
        DB_FILE,
    )
    app.run(
        host=args.host,
        port=args.port,
        debug=False,
        threaded=True,
        use_reloader=False,
    )
    return 0


def _auto_init_enabled(argv):
    """Skip schema work for commands that must run on a damaged database."""
    recovery_flags = {"--restore", "--check", "--hash-password", "--init-token"}
    return not any(flag in argv for flag in recovery_flags)


if _auto_init_enabled(sys.argv[1:]):
    init_db()

if __name__ == "__main__":
    raise SystemExit(main())
