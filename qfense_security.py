#!/usr/bin/env python3
"""Security configuration and small helpers shared by QFense services.

The module deliberately has no Flask dependency so the log bridge can import
it without starting the web application.  Every value is read from the
environment at call time, which keeps tests and containers independent and
lets an operator rotate a token without editing code.

Defaults are secure for the local development workflow: the dashboard binds to
loopback, secrets are stored in ``~/.qfense`` with mode 0600, and a network
listener refuses to start without authentication.  Production deployments
should set the environment variables documented in ``deploy/phase7``.
"""

import functools
import hmac
import ipaddress
import os
import secrets
import stat
import time

DEFAULT_STATE_DIR = os.path.join(os.path.expanduser("~"), ".qfense")
DEFAULT_INGEST_TOKEN_FILE = os.path.join(DEFAULT_STATE_DIR, "ingest.token")
DEFAULT_SECRET_KEY_FILE = os.path.join(DEFAULT_STATE_DIR, "secret.key")


def env_bool(name, default=False):
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() in ("1", "true", "yes", "on")


def env_int(name, default):
    try:
        return int(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default


def env_float(name, default):
    try:
        return float(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default


def secure_umask():
    """Make every file this process creates private by default."""
    os.umask(0o077)


def is_loopback(address):
    """Return True for an IPv4/IPv6 loopback peer address."""
    if not address:
        return False
    value = address.strip()
    if value.startswith("::ffff:"):
        value = value[7:]
    try:
        return ipaddress.ip_address(value).is_loopback
    except ValueError:
        return False


def tokens_equal(provided, expected):
    """Constant-time token comparison that also rejects empty values."""
    if not provided or not expected:
        return False
    return hmac.compare_digest(str(provided), str(expected))


def extract_token(headers):
    """Read an ingest token from ``Authorization: Bearer`` or a custom header."""
    authorization = headers.get("Authorization", "")
    if authorization.lower().startswith("bearer "):
        return authorization[7:].strip()
    return (headers.get("X-QFense-Token") or "").strip() or None


def read_private_file(path, max_bytes=4096):
    """Read a small regular file without following a symlink race."""
    try:
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        return None
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_size > max_bytes:
            return None
        data = os.read(descriptor, max_bytes)
    finally:
        os.close(descriptor)
    try:
        return data.decode("utf-8").strip() or None
    except UnicodeDecodeError:
        return None


def ensure_private_directory(path):
    try:
        os.makedirs(path, mode=0o700, exist_ok=True)
        os.chmod(path, 0o700)
        return True
    except OSError:
        return False


def write_private_file(path, value, mode=0o600):
    """Atomically write a private secret file, refusing a symlink target."""
    directory = os.path.dirname(os.path.abspath(path))
    ensure_private_directory(directory)
    temporary = f"{path}.tmp-{os.getpid()}-{secrets.token_hex(4)}"
    descriptor = os.open(
        temporary,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL,
        mode,
    )
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(value)
            if not value.endswith("\n"):
                handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        os.chmod(path, mode)
    except Exception:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise
    return path


def create_ingest_token(path=None):
    path = path or os.environ.get(
        "QFENSE_INGEST_TOKEN_FILE", DEFAULT_INGEST_TOKEN_FILE
    )
    token = secrets.token_urlsafe(32)
    write_private_file(path, token)
    return path


def load_ingest_token():
    """Return the configured ingest token, or None when auth is unset."""
    value = (os.environ.get("QFENSE_INGEST_TOKEN") or "").strip()
    if value:
        return value
    path = os.environ.get(
        "QFENSE_INGEST_TOKEN_FILE", DEFAULT_INGEST_TOKEN_FILE
    )
    return read_private_file(path)


def load_secret_key():
    """Load a persistent Flask signing key, creating one with 0600 if needed."""
    value = (os.environ.get("QFENSE_SECRET_KEY") or "").strip()
    if value:
        return value
    path = os.environ.get(
        "QFENSE_SECRET_KEY_FILE", DEFAULT_SECRET_KEY_FILE
    )
    existing = read_private_file(path, max_bytes=8192)
    if existing:
        return existing
    if env_bool("QFENSE_DISABLE_SECRET_FILE", False):
        return secrets.token_hex(32)
    key = secrets.token_hex(32)
    try:
        write_private_file(path, key)
        return key
    except OSError:
        # An unwritable home directory must not silently downgrade to a
        # predictable key.  A process-lifetime random key is still safe, but
        # sessions will not survive a restart.
        return secrets.token_hex(32)


@functools.lru_cache(maxsize=8)
def _hash_plaintext_password(password):
    # Imported lazily so the bridge does not pay for it at import time.
    from werkzeug.security import generate_password_hash

    return generate_password_hash(password)


def load_dashboard_password_hash():
    """Return a werkzeug password hash, or None when login is not configured."""
    hashed = (os.environ.get("QFENSE_DASHBOARD_PASSWORD_HASH") or "").strip()
    if hashed:
        return hashed
    plaintext = os.environ.get("QFENSE_DASHBOARD_PASSWORD") or ""
    if plaintext:
        return _hash_plaintext_password(plaintext)
    return None


def verify_dashboard_password(password, password_hash=None):
    if not password or not password_hash:
        return False
    from werkzeug.security import check_password_hash

    try:
        return check_password_hash(password_hash, password)
    except (ValueError, TypeError):
        return False


class SecurityConfig:
    """A snapshot of the security environment for one request or startup."""

    __slots__ = (
        "ingest_token",
        "password_hash",
        "secret_key",
        "cookie_secure",
        "session_hours",
        "max_content_length",
        "sse_max_clients",
        "login_max_attempts",
        "login_window_seconds",
        "trust_proxy",
    )

    def __init__(self):
        self.ingest_token = load_ingest_token()
        self.password_hash = load_dashboard_password_hash()
        self.secret_key = load_secret_key()
        self.cookie_secure = env_bool("QFENSE_COOKIE_SECURE", False)
        self.session_hours = env_float("QFENSE_SESSION_HOURS", 8.0)
        self.max_content_length = env_int(
            "QFENSE_MAX_CONTENT_LENGTH", 1024 * 1024
        )
        self.sse_max_clients = env_int("QFENSE_SSE_MAX_CLIENTS", 32)
        self.login_max_attempts = env_int("QFENSE_LOGIN_MAX_ATTEMPTS", 5)
        self.login_window_seconds = env_float(
            "QFENSE_LOGIN_WINDOW_SECONDS", 300.0
        )
        self.trust_proxy = env_bool("QFENSE_TRUST_PROXY", False)

    @property
    def remote_ingest_requires_token(self):
        return bool(self.ingest_token)

    @property
    def dashboard_login_required(self):
        return bool(self.password_hash)


def load_config():
    return SecurityConfig()


class SlidingWindowLimiter:
    """Small in-memory limiter for login attempts and optional API rates."""

    def __init__(self, max_events, window_seconds):
        self.max_events = max(1, int(max_events))
        self.window_seconds = max(1.0, float(window_seconds))
        self._events = {}

    def _prune(self, key, now):
        cutoff = now - self.window_seconds
        values = [stamp for stamp in self._events.get(key, []) if stamp > cutoff]
        if values:
            self._events[key] = values
        else:
            self._events.pop(key, None)
        return values

    def allow(self, key):
        now = time.monotonic()
        return len(self._prune(key, now)) < self.max_events

    def record(self, key):
        now = time.monotonic()
        values = self._prune(key, now)
        values.append(now)
        self._events[key] = values

    def reset(self, key):
        self._events.pop(key, None)

    def retry_after(self, key):
        now = time.monotonic()
        values = self._prune(key, now)
        if len(values) < self.max_events:
            return 0
        return max(1, int(values[0] + self.window_seconds - now))
