"""Phase 7 security, robustness and deployment-default tests.

The suite uses Flask's test client against the real application module.  It
deliberately exercises the same environment switches an operator would use, so
a regression in request authentication, CSRF, limits or file permissions fails
here before the candidate image is deployed.
"""

import json
import os
import pathlib
import re
import sqlite3
import stat
import sys
import tempfile
import time
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

_TMP = tempfile.mkdtemp(prefix="qfense-phase7-")
os.environ.setdefault("QFENSE_DB", os.path.join(_TMP, "bootstrap.db"))
os.environ["QFENSE_SECRET_KEY"] = "phase7-test-key-not-a-production-secret"
os.environ["QFENSE_INGEST_TOKEN_FILE"] = os.path.join(_TMP, "ingest.token")
os.environ["QFENSE_SECRET_KEY_FILE"] = os.path.join(_TMP, "secret.key")
os.environ["QFENSE_LOGIN_MAX_ATTEMPTS"] = "100"
os.environ.pop("QFENSE_INGEST_TOKEN", None)
os.environ.pop("QFENSE_DASHBOARD_PASSWORD_HASH", None)
os.environ.pop("QFENSE_DASHBOARD_PASSWORD", None)

import bridge  # noqa: E402
import qfense_security  # noqa: E402
import web_dashboard as wd  # noqa: E402
from qfense_schema import EventValidationError  # noqa: E402


def event(**overrides):
    payload = {
        "schema_version": "1.0",
        "event_id": "phase7-event-1",
        "event_type": 2,
        "action": "Keygen Success",
        "pid": 42,
        "proc": "openssl",
        "cgroup_id": 1234,
        "algo": "RSA",
        "timestamp_monotonic_ns": 123456789,
        "clock_domain": "monotonic",
        "source": "phase7-test",
        "node": "qfense",
        "agent_instance": "agent-phase7",
    }
    payload.update(overrides)
    return payload


REMOTE = {"REMOTE_ADDR": "10.20.30.40"}


class Phase7TestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="qfense-phase7-case-")
        wd.DB_FILE = os.path.join(self.tmp, "qfense.db")
        wd.init_db()
        self.client = wd.app.test_client()
        os.environ.pop("QFENSE_INGEST_TOKEN", None)
        os.environ.pop("QFENSE_DASHBOARD_PASSWORD_HASH", None)
        os.environ.pop("QFENSE_DASHBOARD_PASSWORD", None)
        bridge.reset_ingest_token_cache()
        wd._login_limiter.reset(REMOTE["REMOTE_ADDR"])

    def tearDown(self):
        os.environ.pop("QFENSE_INGEST_TOKEN", None)
        os.environ.pop("QFENSE_DASHBOARD_PASSWORD_HASH", None)
        os.environ.pop("QFENSE_DASHBOARD_PASSWORD", None)


class IngestAuthenticationTests(Phase7TestCase):
    def test_remote_ingest_without_configured_token_is_rejected(self):
        # No token is configured, but a remote peer is not loopback: fail closed.
        response = self.client.post(
            "/api/v1/ingest", json=event(), environ_base=REMOTE
        )
        self.assertEqual(response.status_code, 401)
        self.assertIn("Bearer", response.headers.get("WWW-Authenticate", ""))

    def test_configured_token_requires_a_matching_bearer_value(self):
        os.environ["QFENSE_INGEST_TOKEN"] = "correct-token"
        missing = self.client.post(
            "/api/v1/ingest", json=event(), environ_base=REMOTE
        )
        wrong = self.client.post(
            "/api/v1/ingest",
            json=event(event_id="phase7-wrong"),
            environ_base=REMOTE,
            headers={"Authorization": "Bearer wrong-token"},
        )
        accepted = self.client.post(
            "/api/v1/ingest",
            json=event(event_id="phase7-right"),
            environ_base=REMOTE,
            headers={"Authorization": "Bearer correct-token"},
        )
        self.assertEqual(missing.status_code, 401)
        self.assertEqual(wrong.status_code, 401)
        self.assertEqual(accepted.status_code, 200)
        self.assertTrue(accepted.get_json()["status"] == "success")

    def test_loopback_without_token_remains_usable_for_local_development(self):
        response = self.client.post("/api/v1/ingest", json=event())
        self.assertEqual(response.status_code, 200)

    def test_token_does_not_grant_dashboard_read_access(self):
        os.environ["QFENSE_INGEST_TOKEN"] = "correct-token"
        response = self.client.get(
            "/api/v1/events",
            environ_base=REMOTE,
            headers={
                "Authorization": "Bearer correct-token",
                "Accept": "application/json",
            },
        )
        self.assertEqual(response.status_code, 401)

    def test_assess_endpoint_requires_ingest_authentication(self):
        response = self.client.post(
            "/api/v1/assess", json=event(), environ_base=REMOTE
        )
        self.assertEqual(response.status_code, 401)


class DashboardAuthenticationTests(Phase7TestCase):
    def setUp(self):
        super().setUp()
        from werkzeug.security import generate_password_hash

        os.environ["QFENSE_DASHBOARD_PASSWORD_HASH"] = generate_password_hash(
            "correct horse battery staple"
        )

    def _login_page(self):
        return self.client.get("/login", environ_base=REMOTE)

    def _csrf(self):
        with self.client.session_transaction() as session:
            return session.get("csrf_token")

    def test_dashboard_requires_authentication_for_remote_clients(self):
        response = self.client.get(
            "/api/v1/events",
            environ_base=REMOTE,
            headers={"Accept": "application/json"},
        )
        self.assertEqual(response.status_code, 401)
        page = self._login_page()
        self.assertEqual(page.status_code, 200)

    def test_login_rejects_missing_csrf(self):
        self._login_page()
        response = self.client.post(
            "/login",
            environ_base=REMOTE,
            data={"password": "correct horse battery staple"},
        )
        self.assertEqual(response.status_code, 403)

    def test_login_rejects_wrong_password_and_accepts_the_right_one(self):
        self._login_page()
        csrf = self._csrf()
        wrong = self.client.post(
            "/login",
            environ_base=REMOTE,
            data={
                "password": "wrong",
                "csrf_token": csrf,
            },
        )
        self.assertEqual(wrong.status_code, 401)

        ok = self.client.post(
            "/login",
            environ_base=REMOTE,
            data={
                "password": "correct horse battery staple",
                "csrf_token": csrf,
            },
        )
        self.assertEqual(ok.status_code, 302)
        dashboard = self.client.get("/", environ_base=REMOTE)
        self.assertEqual(dashboard.status_code, 200)
        self.assertIn(b"event-log", dashboard.data)

    def test_session_expiry_is_enforced(self):
        self._login_page()
        csrf = self._csrf()
        self.client.post(
            "/login",
            environ_base=REMOTE,
            data={
                "password": "correct horse battery staple",
                "csrf_token": csrf,
            },
        )
        with self.client.session_transaction() as session:
            session["auth_at"] = time.time() - 10 * 24 * 3600
        response = self.client.get(
            "/api/v1/events",
            environ_base=REMOTE,
            headers={"Accept": "application/json"},
        )
        self.assertEqual(response.status_code, 401)

    def test_logout_is_csrf_protected(self):
        self._login_page()
        csrf = self._csrf()
        self.client.post(
            "/login",
            environ_base=REMOTE,
            data={
                "password": "correct horse battery staple",
                "csrf_token": csrf,
            },
        )
        without = self.client.post("/logout", environ_base=REMOTE)
        self.assertEqual(without.status_code, 403)
        with self.client.session_transaction() as session:
            fresh = session.get("csrf_token")
        with_token = self.client.post(
            "/logout",
            environ_base=REMOTE,
            data={"csrf_token": fresh},
        )
        self.assertEqual(with_token.status_code, 302)


class RequestValidationTests(Phase7TestCase):
    def test_malformed_json_is_rejected_without_a_traceback(self):
        response = self.client.post(
            "/api/v1/ingest",
            data="{not json",
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.get_json()["status"], "error")

    def test_oversized_body_is_rejected(self):
        limit = wd.app.config["MAX_CONTENT_LENGTH"]
        response = self.client.post(
            "/api/v1/ingest",
            data=b"{" + b"x" * (limit + 1024),
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 413)

    def test_sql_injection_in_limit_is_rejected_and_database_survives(self):
        self.client.post("/api/v1/ingest", json=event())
        response = self.client.get(
            "/api/v1/events?limit=1%3B%20DROP%20TABLE%20events"
        )
        self.assertEqual(response.status_code, 400)
        conn = sqlite3.connect(wd.DB_FILE)
        try:
            names = {
                row[0]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                )
            }
        finally:
            conn.close()
        self.assertIn("events", names)

    def test_sql_metacharacters_in_fields_are_stored_as_data(self):
        payload = event(
            event_id="phase7-sql",
            proc="'; DROP TABLE events; --",
            action="Keygen Success",
        )
        self.assertEqual(
            self.client.post("/api/v1/ingest", json=payload).status_code, 200
        )
        conn = sqlite3.connect(wd.DB_FILE)
        try:
            stored = conn.execute(
                "SELECT process_name FROM events WHERE event_id = ?",
                ("phase7-sql",),
            ).fetchone()
            count = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        finally:
            conn.close()
        self.assertEqual(stored[0], "'; DROP TABLE events; --")
        self.assertEqual(count, 1)

    def test_unknown_and_invalid_events_are_rejected(self):
        bad = event(pid="not-an-integer")
        response = self.client.post("/api/v1/ingest", json=bad)
        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.get_json()["status"], "error")

    def test_invalid_event_json_is_not_persisted(self):
        with self.assertRaises(EventValidationError):
            wd.validate_event(event(unexpected_field="value"))


class AuthorizationBoundaryTests(Phase7TestCase):
    def test_read_only_dashboard_endpoints_require_authentication(self):
        for path in ("/api/v1/events", "/api/v1/risk/rules", "/export-cbom",
                     "/stream"):
            with self.subTest(path=path):
                response = self.client.get(
                    path,
                    environ_base=REMOTE,
                    headers={"Accept": "application/json"},
                )
                self.assertEqual(response.status_code, 401, path)

    def test_ingest_token_does_not_open_the_stream(self):
        os.environ["QFENSE_INGEST_TOKEN"] = "correct-token"
        response = self.client.get(
            "/stream",
            environ_base=REMOTE,
            headers={
                "Authorization": "Bearer correct-token",
                "Accept": "application/json",
            },
        )
        self.assertEqual(response.status_code, 401)


class XSSAndHeaderTests(Phase7TestCase):
    def test_script_payload_is_returned_as_json_not_html(self):
        payload = event(
            event_id="phase7-xss",
            proc="<img src=x onerror=alert(1)>",
            algo="<script>alert(2)</script>",
        )
        self.assertEqual(
            self.client.post("/api/v1/ingest", json=payload).status_code, 200
        )
        response = self.client.get("/api/v1/events?limit=1")
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.is_json)
        self.assertEqual(response.get_json()[0]["process_name"], payload["proc"])

    def test_dashboard_uses_text_content_and_has_no_inline_event_rendering(self):
        template = (ROOT / "templates" / "index.html").read_text()
        script = (ROOT / "static" / "dashboard.js").read_text()
        self.assertNotIn("innerHTML", template)
        self.assertNotIn("innerHTML", script)
        self.assertIn("textContent", script)
        self.assertNotIn("<script>alert", template)

    def test_security_headers_are_present(self):
        response = self.client.get("/login")
        self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(response.headers["X-Frame-Options"], "DENY")
        self.assertEqual(response.headers["Referrer-Policy"], "no-referrer")
        self.assertIn("default-src 'self'", response.headers["Content-Security-Policy"])
        self.assertEqual(response.headers["Cache-Control"], "no-store")

    def test_health_and_readiness_are_public_and_do_not_expose_secrets(self):
        health = self.client.get("/healthz")
        ready = self.client.get("/readyz")
        self.assertEqual(health.status_code, 200)
        self.assertEqual(ready.status_code, 200)
        self.assertNotIn("token", json.dumps(health.get_json()).lower())


class DatabaseFailureTests(Phase7TestCase):
    def test_readiness_fails_closed_when_database_is_unreachable(self):
        original = wd.DB_FILE
        wd.DB_FILE = os.path.join(self.tmp, "missing", "qfense.db")
        try:
            response = self.client.get("/readyz")
        finally:
            wd.DB_FILE = original
        self.assertEqual(response.status_code, 503)

    def test_ingest_returns_503_when_database_write_fails(self):
        original = wd.DB_FILE
        wd.DB_FILE = os.path.join(self.tmp, "missing", "qfense.db")
        try:
            response = self.client.post("/api/v1/ingest", json=event())
        finally:
            wd.DB_FILE = original
        self.assertEqual(response.status_code, 503)

    def test_backup_and_restore_preserve_events(self):
        from werkzeug.security import generate_password_hash  # noqa: F401

        self.client.post(
            "/api/v1/ingest", json=event(event_id="phase7-backup-1")
        )
        backup = os.path.join(self.tmp, "backup.db")
        wd.backup_database(backup)
        self.assertEqual(stat.S_IMODE(os.stat(backup).st_mode), 0o600)
        ok, detail = wd.check_database(backup)
        self.assertTrue(ok, detail)

        self.client.post(
            "/api/v1/ingest", json=event(event_id="phase7-backup-2")
        )
        wd.restore_database(backup)
        conn = sqlite3.connect(wd.DB_FILE)
        try:
            ids = {
                row[0]
                for row in conn.execute("SELECT event_id FROM events")
            }
        finally:
            conn.close()
        self.assertEqual(ids, {"phase7-backup-1"})
        self.assertTrue(
            any(
                name.startswith("qfense.db.pre-restore-")
                for name in os.listdir(self.tmp)
            )
        )


class SpoolAndSecretTests(unittest.TestCase):
    def test_spool_directories_and_files_are_private(self):
        tmp = tempfile.mkdtemp(prefix="qfense-phase7-spool-")
        spool = bridge.DurableSpool(os.path.join(tmp, "spool"), max_events=1)
        self.assertEqual(
            stat.S_IMODE(os.stat(spool.directory).st_mode), 0o700
        )
        self.assertEqual(
            stat.S_IMODE(os.stat(spool.failed_directory).st_mode), 0o700
        )
        path = spool.store({"event_id": "phase7-spool"})
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        with self.assertRaises(bridge.BridgeError):
            spool.store({"event_id": "phase7-spool-2"})

    def test_ingest_token_file_is_private_and_readable(self):
        tmp = tempfile.mkdtemp(prefix="qfense-phase7-token-")
        path = qfense_security.create_ingest_token(
            os.path.join(tmp, "ingest.token")
        )
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        self.assertTrue(
            qfense_security.read_private_file(path)
        )

    def test_private_file_reader_refuses_symlinks(self):
        tmp = tempfile.mkdtemp(prefix="qfense-phase7-symlink-")
        target = os.path.join(tmp, "target")
        with open(target, "w", encoding="utf-8") as handle:
            handle.write("secret")
        link = os.path.join(tmp, "link")
        os.symlink(target, link)
        self.assertIsNone(qfense_security.read_private_file(link))

    def test_bridge_sends_bearer_token_only_when_configured(self):
        class FakeResponse:
            status_code = 200
            text = ""

            @staticmethod
            def get_json(silent=True):
                return {"status": "success"}

        class FakeSession:
            def __init__(self):
                self.calls = []

            def post(self, url, **kwargs):
                self.calls.append(kwargs)
                return FakeResponse()

        session = FakeSession()
        bridge.forward_event(
            {"event_id": "phase7-auth"}, "http://dashboard/api/v1/ingest",
            session=session, token="token-123",
        )
        self.assertEqual(
            session.calls[0]["headers"]["Authorization"], "Bearer token-123"
        )
        session.calls.clear()
        bridge.forward_event(
            {"event_id": "phase7-noauth"}, "http://dashboard/api/v1/ingest",
            session=session, token=None,
        )
        self.assertNotIn("headers", session.calls[0])


class EventBusBoundTests(unittest.TestCase):
    def test_sse_subscriber_bound_is_enforced(self):
        bus = wd.EventBus(maxsize=1, max_clients=1)
        first = bus.subscribe()
        try:
            with self.assertRaises(wd.EventBusFull):
                bus.subscribe()
        finally:
            bus.unsubscribe(first)

    def test_close_all_releases_waiting_subscribers(self):
        bus = wd.EventBus(maxsize=1, max_clients=2)
        sub = bus.subscribe()
        bus.close_all()
        self.assertTrue(sub.closed)
        self.assertEqual(bus.subscriber_count, 0)


class DeploymentDefaultTests(unittest.TestCase):
    def test_candidate_daemonset_is_separate_and_least_privilege(self):
        text = (ROOT / "deploy" / "phase7" / "daemonset-candidate.yaml").read_text()
        self.assertIn("name: qfense-agent-phase7-candidate", text)
        self.assertIn("automountServiceAccountToken: false", text)
        self.assertIn("readOnlyRootFilesystem: true", text)
        self.assertNotIn("privileged: true", text)
        self.assertIn("- ALL", text)
        self.assertIn("memory: 512Mi", text)
        self.assertIn("livenessProbe:", text)
        self.assertIn("image: qfense-core:phase7-candidate", text)

    def test_bridge_rbac_is_read_only_for_pods_and_logs(self):
        text = (ROOT / "deploy" / "phase7" / "rbac-bridge.yaml").read_text()
        self.assertIn('resources: ["pods"]', text)
        self.assertIn('resources: ["pods/log"]', text)
        self.assertNotIn("secrets", text)
        self.assertNotIn("create", text)
        self.assertNotIn("delete", text)

    def test_dockerfile_does_not_copy_secrets_or_install_tooling(self):
        text = (ROOT / "core-agent" / "Dockerfile").read_text()
        self.assertNotIn("COPY . ", text)
        self.assertIn("--no-install-recommends", text)
        self.assertIn("ENTRYPOINT", text)
        self.assertNotIn("apt-get install -y curl", text)

    def test_requirements_have_upper_bounds(self):
        text = (ROOT / "requirements.txt").read_text()
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            self.assertRegex(line, r"[<>=]")
            self.assertIn("<", line, f"unbounded dependency: {line}")

    def test_no_obvious_secrets_are_tracked(self):
        patterns = [
            re.compile(r"BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY"),
            re.compile(r"AKIA[0-9A-Z]{16}"),
            re.compile(r"QFENSE_INGEST_TOKEN\s*=\s*['\"][^'\"]+['\"]"),
            re.compile(r"password\s*=\s*['\"][^'\"]{8,}['\"]", re.I),
        ]
        offenders = []
        for path in ROOT.rglob("*"):
            if not path.is_file() or ".git" in path.parts:
                continue
            relative = path.relative_to(ROOT)
            # Benchmark TLS fixtures are generated measurement keys, not
            # deployed credentials; the directory is also gitignored.
            if relative.parts[:2] in {
                ("benchmarks", "phase6a"),
                ("benchmarks", "phase6b"),
            } and "raw" in relative.parts:
                continue
            if path.suffix in {".db", ".pyc", ".o", ".so", ".bin", ".key"}:
                continue
            if path.stat().st_size > 2_000_000:
                continue
            try:
                text = path.read_text(errors="ignore")
            except OSError:
                continue
            for pattern in patterns:
                if pattern.search(text):
                    offenders.append(str(path.relative_to(ROOT)))
                    break
        self.assertEqual(offenders, [])


if __name__ == "__main__":
    unittest.main()
