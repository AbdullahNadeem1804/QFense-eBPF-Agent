#!/usr/bin/env python3
"""QFense Kubernetes log bridge.

Reads newline-delimited JSON events emitted by the CO-RE agent from Kubernetes
container logs, validates and enriches them, and forwards them to the Flask
control plane.

Phase 1 adds strict v1 validation, bounded retries with backoff, a durable
on-disk outbox so a dashboard outage or bridge restart does not silently lose
events, and kubectl log-stream reconnection. Legacy unversioned Phase 0 events
are still accepted for compatibility with the live old agent image.
"""

import argparse
import datetime
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import threading
import time
import uuid

import requests

import qfense_security
from qfense_schema import EventValidationError, validate_event

DEFAULT_NAMESPACE = "kube-system"
DEFAULT_SELECTOR = "app=qfense-agent"
DEFAULT_DASHBOARD_URL = "http://localhost:5000/api/v1/ingest"
DEFAULT_SOURCE = "kubernetes-core-agent"
DEFAULT_SPOOL_DIR = os.path.join(os.path.expanduser("~"), ".qfense", "bridge-spool")
DEFAULT_CGROUP_ROOT = os.environ.get("QFENSE_CGROUP_ROOT", "/sys/fs/cgroup")
DEFAULT_CGROUP_MAX_DEPTH = int(os.environ.get("QFENSE_CGROUP_MAX_DEPTH", "12"))
DEFAULT_CGROUP_CACHE_SECONDS = float(
    os.environ.get("QFENSE_CGROUP_CACHE_SECONDS", "5")
)
DEFAULT_CHECKPOINT_DIR = os.path.join(
    os.path.expanduser("~"), ".qfense", "bridge-checkpoints"
)
DEFAULT_OVERLAP_SECONDS = 10.0
DEFAULT_POD_DISCOVERY_SECONDS = 10.0
DEFAULT_CHECKPOINT_PERSIST_SECONDS = 1.0
DEFAULT_RECOVERY_TIMEOUT_SECONDS = 30.0
DEFAULT_RECONNECT_DELAY_MAX = 30.0

# kubectl --timestamps emits RFC3339 timestamps, often with nanoseconds. The
# parser accepts a numeric offset as well as ``Z``. Timestamps are only used for
# checkpointing and bounded --since-time replay; producer event identity remains
# ``event_id`` and producer ordering remains ``timestamp_monotonic_ns``.
_RFC3339_PATTERN = re.compile(
    r"^(?P<year>\d{4})-(?P<month>\d{2})-(?P<day>\d{2})"
    r"T(?P<hour>\d{2}):(?P<minute>\d{2}):(?P<second>\d{2})"
    r"(?:\.(?P<fraction>\d{1,9}))?"
    r"(?P<tz>Z|z|[+-]\d{2}:\d{2})$"
)

# Container runtimes embed a 64-hex-character container ID in the cgroup path.
CONTAINER_ID_PATTERNS = (
    re.compile(r"(?:docker|containerd|cri-containerd|cri-o)-([a-f0-9]{64})"),
    re.compile(r"/pod[a-f0-9\-]+/([a-f0-9]{64})"),
    re.compile(r"/([a-f0-9]{64})$", re.MULTILINE),
)

# Tokens that indicate a container cgroup, even when the ID could not be parsed.
CONTAINER_CGROUP_TOKENS = (
    "kubepods",
    "docker",
    "containerd",
    "cri-containerd",
    "crio",
    "libpod",
)

# Positive host evidence: cgroup v2/systemd slices used by host services.
HOST_CGROUP_PREFIXES = (
    "/user.slice",
    "/system.slice",
    "/init.scope",
    "/machine.slice",
)


class BridgeError(RuntimeError):
    """Base class for visible bridge failures."""

    def __init__(self, message, retryable=True, status=None):
        self.retryable = retryable
        self.status = status
        super().__init__(message)


# cgroup_id -> (expiry, path) for event-time attribution. Cgroup IDs are the
# kernfs node IDs exposed by bpf_get_current_cgroup_id(), which are also the
# inode numbers of the matching directories in the cgroup filesystem.
_CGROUP_PATH_CACHE = {}
_CGROUP_PATH_CACHE_LOCK = threading.Lock()


def _coerce_cgroup_id(value):
    if value is None or isinstance(value, bool):
        return None
    try:
        cgroup_id = int(value)
    except (TypeError, ValueError):
        return None
    if cgroup_id < 0:
        return None
    return cgroup_id


def _walk_cgroup_tree(root, max_depth):
    root = os.path.abspath(root)
    root_depth = root.rstrip(os.sep).count(os.sep)
    stack = [root]
    while stack:
        path = stack.pop()
        try:
            info = os.stat(path, follow_symlinks=False)
        except OSError:
            continue
        if stat.S_ISDIR(info.st_mode):
            yield path, info.st_ino
        depth = path.rstrip(os.sep).count(os.sep) - root_depth
        if depth >= max_depth:
            continue
        try:
            with os.scandir(path) as entries:
                for entry in entries:
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(entry.path)
                    except OSError:
                        continue
        except OSError:
            continue


def find_cgroup_path(
    cgroup_id,
    cgroup_root=DEFAULT_CGROUP_ROOT,
    max_depth=DEFAULT_CGROUP_MAX_DEPTH,
    cache_seconds=DEFAULT_CGROUP_CACHE_SECONDS,
):
    """Map an event-time cgroup ID to its cgroup directory, or ``None``.

    The mapping is safe because it never guesses: a deleted cgroup produces
    ``None`` and the caller must report ``UNRESOLVED``.
    """
    cgroup_id = _coerce_cgroup_id(cgroup_id)
    if cgroup_id is None:
        return None
    root = os.path.abspath(cgroup_root)
    key = (root, cgroup_id)
    now = time.monotonic()
    if cache_seconds > 0:
        with _CGROUP_PATH_CACHE_LOCK:
            cached = _CGROUP_PATH_CACHE.get(key)
        if cached is not None and cached[0] > now:
            return cached[1]

    found = None
    for path, inode in _walk_cgroup_tree(root, max_depth):
        if inode == cgroup_id:
            found = path
            break

    if cache_seconds > 0:
        # A miss is cached briefly so a stream of events from an already
        # deleted cgroup does not rescan the tree for every event.
        ttl = cache_seconds if found is not None else min(1.0, cache_seconds)
        with _CGROUP_PATH_CACHE_LOCK:
            _CGROUP_PATH_CACHE[key] = (now + ttl, found)
    return found


def _classify_cgroup_path(path, cgroup_root):
    """Classify a cgroup directory without inventing container identity."""
    try:
        relative = os.path.relpath(path, os.path.abspath(cgroup_root))
    except ValueError:
        relative = path
    normalized = "/" + relative.replace(os.sep, "/")
    if normalized == "/.":
        normalized = "/"

    for pattern in CONTAINER_ID_PATTERNS:
        match = pattern.search(normalized)
        if match:
            return match.group(1)[:12]

    if any(token in normalized for token in CONTAINER_CGROUP_TOKENS):
        # It is containerized, but the ID format is not understood.
        return "UNRESOLVED"
    if any(normalized.startswith(prefix) for prefix in HOST_CGROUP_PREFIXES):
        return "Host Process"
    return "UNRESOLVED"


def resolve_container_id(
    pid,
    proc_root="/proc",
    cgroup_id=None,
    cgroup_root=DEFAULT_CGROUP_ROOT,
):
    """Resolve a container identity, preferring the event-time cgroup ID.

    ``cgroup_id`` is captured by the eBPF loader at the moment of the event, so
    it remains valid after a short-lived process exits. When it is present, a
    missing cgroup is reported as ``UNRESOLVED`` instead of falling back to a
    possibly reused PID. Without an event-time ID, the legacy ``/proc`` lookup
    is used.

    Returns "Host Process" only when the cgroup path is positively identified as
    a host systemd slice. Unknown or unparsable container cgroups return
    "UNRESOLVED"; they are never guessed to be host processes.
    """
    if cgroup_id is not None:
        event_cgroup_id = _coerce_cgroup_id(cgroup_id)
        if event_cgroup_id is None:
            # A present-but-invalid cgroup ID must not downgrade to a PID
            # lookup that could race with PID reuse.
            return "UNRESOLVED"
        resolved_path = find_cgroup_path(event_cgroup_id, cgroup_root=cgroup_root)
        if resolved_path is None:
            # The cgroup was removed, or the ID is not ours to interpret. A
            # /proc lookup now would race with PID reuse and could attribute the
            # event to an unrelated container.
            return "UNRESOLVED"
        return _classify_cgroup_path(resolved_path, cgroup_root)

    if pid is None:
        return "UNRESOLVED"

    try:
        pid_int = int(pid)
        if pid_int <= 0:
            return "UNRESOLVED"
    except (TypeError, ValueError):
        return "UNRESOLVED"

    cgroup_path = os.path.join(proc_root, str(pid_int), "cgroup")
    try:
        with open(cgroup_path, "r", encoding="utf-8", errors="replace") as handle:
            cgroup_text = handle.read()
    except (FileNotFoundError, ProcessLookupError, PermissionError):
        # Short-lived process or process namespace mismatch.
        return "UNRESOLVED"
    except OSError:
        return "UNRESOLVED"

    for pattern in CONTAINER_ID_PATTERNS:
        match = pattern.search(cgroup_text)
        if match:
            return match.group(1)[:12]

    stripped = cgroup_text.strip()
    # cgroup v2 lines look like "0::/path"; v1 lines look like "12:pids:/path".
    paths = []
    for line in stripped.splitlines():
        parts = line.split(":", 2)
        if len(parts) == 3 and parts[2].strip():
            paths.append(parts[2].strip())
    if not paths:
        paths = [stripped]

    if any(
        token in path
        for path in paths
        for token in CONTAINER_CGROUP_TOKENS
    ):
        # It is containerized, but the ID format is not understood.
        return "UNRESOLVED"
    if any(path.startswith(HOST_CGROUP_PREFIXES) for path in paths):
        return "Host Process"
    return "UNRESOLVED"


def parse_event_line(line):
    """Parse one agent log line. Non-JSON and non-object lines are ignored."""
    if not isinstance(line, str):
        return None
    line = line.strip()
    if not line.startswith("{"):
        return None
    try:
        event = json.loads(line)
    except json.JSONDecodeError:
        return None
    if not isinstance(event, dict):
        return None
    return event


def _utc_now_iso():
    return (
        datetime.datetime.now(datetime.timezone.utc)
        .isoformat()
        .replace("+00:00", "Z")
    )


def parse_rfc3339_timestamp(value):
    """Parse an RFC3339 timestamp, returning an aware UTC datetime or None.

    ``kubectl logs --timestamps`` normally emits nanosecond precision. Python
    datetimes carry microseconds, so the extra digits are truncated (never
    rounded up). This is safe for an overlap window: the resulting instant is
    never later than the observed log timestamp.
    """
    if not isinstance(value, str):
        return None
    match = _RFC3339_PATTERN.match(value.strip())
    if not match:
        return None

    fraction = (match.group("fraction") or "")[:6].ljust(6, "0")
    zone = match.group("tz")
    try:
        if zone in ("Z", "z"):
            tzinfo = datetime.timezone.utc
        else:
            sign = 1 if zone[0] == "+" else -1
            hours = int(zone[1:3])
            minutes = int(zone[4:6])
            if hours > 23 or minutes > 59:
                return None
            tzinfo = datetime.timezone(
                sign * datetime.timedelta(hours=hours, minutes=minutes)
            )
        parsed = datetime.datetime(
            int(match.group("year")),
            int(match.group("month")),
            int(match.group("day")),
            int(match.group("hour")),
            int(match.group("minute")),
            int(match.group("second")),
            int(fraction),
            tzinfo=tzinfo,
        )
    except ValueError:
        return None
    return parsed.astimezone(datetime.timezone.utc)


def format_rfc3339_timestamp(value, microseconds=False):
    """Format an aware datetime as a correctly formed RFC3339 UTC string.

    ``--since-time`` uses second precision. Truncating down is intentional: the
    overlap window already covers the sub-second boundary, and only
    ``time.RFC3339``-safe text is ever passed to kubectl.
    """
    if not isinstance(value, datetime.datetime) or value.tzinfo is None:
        raise ValueError("timestamp must be a timezone-aware datetime")
    value = value.astimezone(datetime.timezone.utc)
    if microseconds and value.microsecond:
        return value.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    return value.strftime("%Y-%m-%dT%H:%M:%SZ")


def split_kubectl_log_line(line):
    """Split a kubectl ``--timestamps`` line into ``(payload, ts, malformed)``.

    Kubelet prefixes every line with an RFC3339 timestamp. Non-timestamped JSON
    (used by ``--log-file`` and by tests) is accepted unchanged. A malformed
    timestamp prefix never reaches ``--since-time``; the JSON body is still
    processed so a single bad prefix does not discard an event.
    """
    if not isinstance(line, str):
        return line, None, False

    text = line.rstrip("\r\n")
    if not text.strip():
        return text, None, False

    stripped = text.lstrip("\ufeff")
    if stripped.lstrip().startswith("{"):
        return stripped, None, False

    parts = stripped.split(None, 1)
    if len(parts) == 2:
        timestamp = parse_rfc3339_timestamp(parts[0])
        if timestamp is not None:
            return parts[1], timestamp, False

    marker = stripped.find("{")
    if marker > 0:
        return stripped[marker:], None, True
    return stripped, None, False


def _resolve_container(resolver, pid, cgroup_id):
    try:
        return resolver(pid, cgroup_id=cgroup_id)
    except TypeError:
        # Backward-compatible custom resolvers take only the PID.
        return resolver(pid)


def enrich_event(event, source=DEFAULT_SOURCE, resolver=resolve_container_id):
    """Add container and source context without discarding loader provenance."""
    if not isinstance(event, dict):
        raise ValueError("event must be a JSON object")

    enriched = dict(event)
    if not enriched.get("container"):
        enriched["container"] = _resolve_container(
            resolver, enriched.get("pid"), enriched.get("cgroup_id")
        )
    if not enriched.get("source"):
        enriched["source"] = source or "unknown"
    return enriched


_TOKEN_CACHE = {"value": None, "loaded": False}
_TOKEN_LOCK = threading.Lock()


def ingest_token():
    """Return the configured ingest token, or None when auth is disabled.

    ``QFENSE_INGEST_TOKEN`` wins for explicit configuration.  Otherwise the
    private token file shared with the dashboard is read once and cached; a
    rotation is picked up by restarting the bridge.
    """
    value = (os.environ.get("QFENSE_INGEST_TOKEN") or "").strip()
    if value:
        return value
    with _TOKEN_LOCK:
        if not _TOKEN_CACHE["loaded"]:
            _TOKEN_CACHE["value"] = qfense_security.load_ingest_token()
            _TOKEN_CACHE["loaded"] = True
        return _TOKEN_CACHE["value"]


def reset_ingest_token_cache():
    with _TOKEN_LOCK:
        _TOKEN_CACHE["value"] = None
        _TOKEN_CACHE["loaded"] = False


def forward_event(event, dashboard_url, timeout=5.0, session=None, token=None):
    """POST one event. Raise BridgeError on transport or HTTP failure.

    Offsets and 5xx responses are retryable. Other 4xx responses are permanent
    request rejections and are not retried.  When an ingest token is configured
    it is sent as a bearer credential; without one the request keeps the
    historical shape so loopback development and replay fixtures are unchanged.
    """
    session = session or requests
    token = token or ingest_token()
    kwargs = {"json": event, "timeout": timeout}
    if token:
        kwargs["headers"] = {"Authorization": f"Bearer {token}"}
    try:
        response = session.post(dashboard_url, **kwargs)
    except requests.RequestException as exc:
        raise BridgeError(f"dashboard request failed: {exc}", retryable=True) from exc

    if response.status_code < 200 or response.status_code >= 300:
        body = (getattr(response, "text", "") or "")[:300]
        retryable = response.status_code >= 500 or response.status_code in (408, 429)
        raise BridgeError(
            f"dashboard returned HTTP {response.status_code}: {body}",
            retryable=retryable,
            status=response.status_code,
        )
    return response


def _response_was_duplicate(response):
    try:
        if hasattr(response, "get_json"):
            payload = response.get_json(silent=True)
        elif hasattr(response, "json"):
            payload = response.json()
        else:
            return False
        return bool(isinstance(payload, dict) and payload.get("duplicate"))
    except Exception:
        return False


def deliver_with_retry(
    event,
    dashboard_url,
    timeout,
    post,
    retries=0,
    backoff=0.5,
    backoff_max=10.0,
    sleep=time.sleep,
    out=None,
    stats=None,
):
    """Deliver one event, retrying only failures that can succeed later."""
    attempt = 0
    while True:
        try:
            return post(event, dashboard_url, timeout)
        except BridgeError as exc:
            if not exc.retryable or attempt >= retries:
                raise
            delay = min(backoff_max, backoff * (2 ** attempt))
            attempt += 1
            if stats is not None:
                stats["retries"] = stats.get("retries", 0) + 1
            if out is not None:
                print(
                    f"[!] Delivery retry {attempt}/{retries} for "
                    f"event_id={event.get('event_id', '<missing>')} in {delay:g}s: {exc}",
                    file=out,
                    flush=True,
                )
            sleep(delay)


class DurableSpool:
    """One-file-per-event on-disk outbox bounded by a maximum event count."""

    def __init__(self, directory, max_events=10000):
        self.directory = os.path.abspath(directory)
        self.failed_directory = os.path.join(self.directory, "failed")
        self.max_events = max_events
        self._flush_lock = threading.Lock()
        # Per-pod stream workers store and remove events concurrently. The
        # reentrant lock keeps the event-count bound and file transitions
        # consistent without holding it during network delivery.
        self._lock = threading.RLock()
        for directory in (self.directory, self.failed_directory):
            os.makedirs(directory, mode=0o700, exist_ok=True)
            try:
                os.chmod(directory, 0o700)
            except OSError:
                pass

    def _write_private(self, path, data):
        descriptor = os.open(
            path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            0o600,
        )
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())

    def _paths(self):
        with self._lock:
            try:
                names = [
                    name
                    for name in os.listdir(self.directory)
                    if name.endswith(".json")
                ]
            except OSError as exc:
                raise BridgeError(
                    f"cannot list spool directory: {exc}", retryable=False
                )
            return [
                os.path.join(self.directory, name) for name in sorted(names)
            ]

    def pending(self):
        return self._paths()

    def count(self):
        return len(self._paths())

    def store(self, event):
        with self._lock:
            if self.count() >= self.max_events:
                raise BridgeError(
                    f"durable spool is full ({self.max_events} events)",
                    retryable=False,
                )
            name = f"event-{time.time_ns()}-{uuid.uuid4().hex}.json"
            final_path = os.path.join(self.directory, name)
            temporary_path = final_path + ".tmp"
            data = json.dumps(event, sort_keys=True) + "\n"
            try:
                self._write_private(temporary_path, data)
                os.replace(temporary_path, final_path)
                try:
                    os.chmod(final_path, 0o600)
                except OSError:
                    pass
            except OSError as exc:
                try:
                    os.unlink(temporary_path)
                except OSError:
                    pass
                raise BridgeError(
                    f"cannot persist event to spool: {exc}", retryable=False
                )
            return final_path

    def load(self, path):
        try:
            with open(path, "r", encoding="utf-8") as handle:
                event = json.load(handle)
        except (OSError, json.JSONDecodeError) as exc:
            raise BridgeError(f"cannot read spooled event {path}: {exc}") from exc
        if not isinstance(event, dict):
            raise BridgeError(f"spooled event {path} is not a JSON object")
        return event

    def discard(self, path):
        with self._lock:
            try:
                os.unlink(path)
            except FileNotFoundError:
                pass
            except OSError as exc:
                raise BridgeError(f"cannot remove delivered spool event: {exc}")

    def quarantine(self, path):
        with self._lock:
            name = os.path.basename(path)
            destination = os.path.join(
                self.failed_directory, f"{time.time_ns()}-{name}"
            )
            try:
                os.replace(path, destination)
            except OSError as exc:
                raise BridgeError(f"cannot quarantine spooled event: {exc}")
            return destination

    def flush(self, deliver, out=None):
        # A periodic flusher and the stream-exit path may both call this.
        # Serialize them so one spooled event is not delivered twice on purpose.
        with self._flush_lock:
            return self._flush_locked(deliver, out=out)

    def _flush_locked(self, deliver, out=None):
        stats = {"delivered": 0, "quarantined": 0, "deferred": 0}
        for path in self.pending():
            try:
                event = self.load(path)
            except BridgeError as exc:
                self.quarantine(path)
                stats["quarantined"] += 1
                if out is not None:
                    print(f"[!] Quarantined unreadable spooled event: {exc}", file=out)
                continue

            try:
                deliver(event)
            except BridgeError as exc:
                if exc.retryable:
                    # Preserve order and avoid hammering an unavailable API.
                    stats["deferred"] += 1
                    if out is not None:
                        print(
                            f"[!] Spool delivery deferred for "
                            f"event_id={event.get('event_id', '<missing>')}: {exc}",
                            file=out,
                        )
                    break
                self.quarantine(path)
                stats["quarantined"] += 1
                if out is not None:
                    print(
                        f"[!] Quarantined permanently rejected event "
                        f"event_id={event.get('event_id', '<missing>')}: {exc}",
                        file=out,
                    )
                continue

            self.discard(path)
            stats["delivered"] += 1
        return stats


def flush_spool(
    spool,
    dashboard_url,
    timeout=5.0,
    post=forward_event,
    retries=0,
    backoff=0.5,
    backoff_max=10.0,
    sleep=time.sleep,
    out=None,
):
    """Try to deliver every spooled event once with the normal retry policy."""

    def deliver(event):
        return deliver_with_retry(
            event,
            dashboard_url,
            timeout,
            post,
            retries=retries,
            backoff=backoff,
            backoff_max=backoff_max,
            sleep=sleep,
            out=out,
        )

    return spool.flush(deliver, out=out)


class SpoolFlusher:
    """Flush the durable spool periodically while a log stream is live.

    Without this, an event spooled during a long-running stream is only retried
    when the stream exits. The flusher is a daemon thread; ``stop`` is called on
    every return path so normal shutdown still performs a final synchronous
    flush.
    """

    def __init__(self, flush, interval, out=None, label="Periodic spool flush"):
        if interval <= 0:
            raise ValueError("interval must be positive")
        self._flush = flush
        self.interval = interval
        self.out = out
        self.label = label
        self._stop = threading.Event()
        self._thread = None
        self._stats_lock = threading.Lock()
        self.totals = {
            "runs": 0,
            "delivered": 0,
            "quarantined": 0,
            "deferred": 0,
            "errors": 0,
        }

    def flush_once(self):
        stats = self._flush()
        with self._stats_lock:
            self.totals["runs"] += 1
            for key in ("delivered", "quarantined", "deferred"):
                self.totals[key] += int(stats.get(key, 0))
        return stats

    def _run(self):
        while not self._stop.wait(self.interval):
            try:
                stats = self.flush_once()
            except Exception as exc:  # pragma: no cover - defensive thread guard
                with self._stats_lock:
                    self.totals["errors"] += 1
                if self.out is not None:
                    print(
                        f"[!] {self.label} failed: {exc}",
                        file=self.out,
                        flush=True,
                    )
                continue
            if self.out is not None and (
                stats.get("delivered")
                or stats.get("deferred")
                or stats.get("quarantined")
            ):
                print(f"[*] {self.label}: {stats}", file=self.out, flush=True)

    def start(self):
        self._thread = threading.Thread(
            target=self._run,
            name="qfense-spool-flusher",
            daemon=True,
        )
        self._thread.start()
        return self

    def stop(self, timeout=5.0):
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=timeout)


def stream_events(
    stream,
    dashboard_url,
    source=DEFAULT_SOURCE,
    timeout=5.0,
    resolver=resolve_container_id,
    post=forward_event,
    out=None,
    retries=0,
    retry_backoff=0.5,
    retry_backoff_max=10.0,
    sleep=time.sleep,
    spool=None,
    validator=validate_event,
):
    """Validate, enrich and forward every JSON event from an iterable of lines."""
    out = out or sys.stdout
    stats = {
        "received": 0,
        "delivered": 0,
        "parse_errors": 0,
        "schema_errors": 0,
        "delivery_errors": 0,
        "retries": 0,
        "spooled": 0,
        "spool_errors": 0,
        "quarantined": 0,
        "duplicates": 0,
        "lost": 0,
    }

    for raw_line in stream:
        event = parse_event_line(raw_line)
        if event is None:
            if isinstance(raw_line, str) and raw_line.strip().startswith("{"):
                stats["parse_errors"] += 1
                print(
                    f"[!] Discarding malformed JSON line: {raw_line.strip()[:200]}",
                    file=out,
                    flush=True,
                )
            continue

        try:
            validator(event)
        except EventValidationError as exc:
            stats["schema_errors"] += 1
            print(
                f"[!] Rejected schema event: {exc} errors={exc.errors}",
                file=out,
                flush=True,
            )
            continue

        stats["received"] += 1
        event = enrich_event(event, source=source, resolver=resolver)
        event_id = event.get("event_id", "<missing>")

        spool_path = None
        if spool is not None:
            try:
                spool_path = spool.store(event)
            except BridgeError as exc:
                stats["spool_errors"] += 1
                print(
                    f"[!] Durable spool unavailable for event_id={event_id}: {exc}",
                    file=out,
                    flush=True,
                )

        try:
            response = deliver_with_retry(
                event,
                dashboard_url,
                timeout,
                post,
                retries=retries,
                backoff=retry_backoff,
                backoff_max=retry_backoff_max,
                sleep=sleep,
                out=out,
                stats=stats,
            )
        except BridgeError as exc:
            stats["delivery_errors"] += 1
            if spool_path is not None:
                if exc.retryable:
                    stats["spooled"] += 1
                else:
                    try:
                        spool.quarantine(spool_path)
                        stats["quarantined"] += 1
                    except BridgeError as quarantine_exc:
                        print(f"[!] {quarantine_exc}", file=out, flush=True)
            elif exc.retryable:
                # The event was valid but there was no durable copy (spool
                # disabled or full) and the collector did not accept it.
                stats["lost"] += 1
                print(
                    f"[loss] event_id={event_id} was not durably stored and "
                    f"could not be delivered: {exc}",
                    file=out,
                    flush=True,
                )
            print(
                f"[!] Delivery failed for event_id={event_id}: {exc}",
                file=out,
                flush=True,
            )
            continue

        if spool_path is not None:
            try:
                spool.discard(spool_path)
            except BridgeError as exc:
                print(f"[!] {exc}", file=out, flush=True)
                stats["spooled"] += 1

        stats["delivered"] += 1
        if _response_was_duplicate(response):
            stats["duplicates"] += 1
        print(
            f"[>] Accepted: {event.get('action')} - {event.get('algo')} "
            f"(source={event.get('source')}, container={event.get('container')}, "
            f"event_id={event_id})",
            file=out,
            flush=True,
        )

    return stats


def _merge_stats(target, source):
    """Add scalar counters from one stats mapping into another."""
    for key, value in (source or {}).items():
        if isinstance(value, bool):
            target[key] = value
        elif isinstance(value, (int, float)):
            target[key] = target.get(key, 0) + value
        else:
            target[key] = value
    return target


class RecoveryLedger:
    """Append-only JSONL record of windows that could not be replayed.

    A gap record never claims that events were produced in the window. It
    records that QFense could not prove recovery for the interval because the
    source logs were unavailable, rotated, or deleted before replay.
    """

    def __init__(self, path, out=None):
        self.path = os.path.abspath(path)
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        self.out = out
        self._lock = threading.Lock()
        self.counts = {}
        self.unrecoverable_counts = {}

    def record(self, kind, unrecoverable=True, **fields):
        record = {
            "detected_at": _utc_now_iso(),
            "kind": kind,
            "unrecoverable": bool(unrecoverable),
        }
        record.update({key: value for key, value in fields.items() if value is not None})
        line = json.dumps(record, sort_keys=True, default=str) + "\n"
        with self._lock:
            try:
                with open(self.path, "a", encoding="utf-8") as handle:
                    handle.write(line)
                    handle.flush()
                    os.fsync(handle.fileno())
            except OSError as exc:
                if self.out is not None:
                    print(
                        f"[!] Could not append recovery ledger {self.path}: {exc}",
                        file=self.out,
                        flush=True,
                    )
            self.counts[kind] = self.counts.get(kind, 0) + 1
            if unrecoverable:
                self.unrecoverable_counts[kind] = (
                    self.unrecoverable_counts.get(kind, 0) + 1
                )

        if self.out is not None:
            interval = ""
            if fields.get("from_timestamp") or fields.get("to_timestamp"):
                interval = (
                    f" [{fields.get('from_timestamp', '?')} .. "
                    f"{fields.get('to_timestamp', '?')}]"
                )
            scope = ""
            if fields.get("pod_name"):
                scope = (
                    f" pod={fields.get('pod_name')}"
                    f" container={fields.get('container_name', '?')}"
                )
            marker = "[gap]" if unrecoverable else "[warn]"
            print(f"{marker} {kind}{scope}{interval}", file=self.out, flush=True)
        return record

    @property
    def total(self):
        with self._lock:
            return sum(self.counts.values())

    @property
    def unrecoverable_total(self):
        with self._lock:
            return sum(self.unrecoverable_counts.values())


class CheckpointStore:
    """Durable per-pod/container checkpoints beside the bridge spool.

    The key includes pod UID and container identity, so a recreated pod or a
    restarted container never inherits another stream's position. The stored
    timestamp is a kubelet log timestamp only; ``timestamp_monotonic_ns`` is
    kept for diagnostics and is never compared with it.
    """

    VERSION = 1

    def __init__(self, directory):
        self.directory = os.path.abspath(directory)
        os.makedirs(self.directory, mode=0o700, exist_ok=True)
        try:
            os.chmod(self.directory, 0o700)
        except OSError:
            pass
        self._lock = threading.RLock()

    @staticmethod
    def key(pod_uid, container_name, container_identity):
        raw = f"{pod_uid}\0{container_name}\0{container_identity}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def _path(self, key):
        return os.path.join(self.directory, f"checkpoint-{key}.json")

    def load(self, key):
        path = self._path(key)
        try:
            with open(path, "r", encoding="utf-8") as handle:
                data = json.load(handle)
        except FileNotFoundError:
            return None
        except (OSError, json.JSONDecodeError, ValueError):
            # A corrupt checkpoint must never be guessed at. Falling back to a
            # full replay is safe because ingestion is idempotent.
            return None
        if not isinstance(data, dict) or data.get("key") != key:
            return None
        return data

    def save(self, checkpoint):
        if not isinstance(checkpoint, dict) or not checkpoint.get("key"):
            raise BridgeError("checkpoint is missing its key", retryable=False)
        data = dict(checkpoint)
        data["updated_at"] = _utc_now_iso()
        data.setdefault("created_at", data["updated_at"])
        data.setdefault("checkpoint_version", self.VERSION)
        path = self._path(data["key"])
        temporary_path = f"{path}.tmp-{uuid.uuid4().hex}"
        payload = json.dumps(data, sort_keys=True) + "\n"
        with self._lock:
            try:
                descriptor = os.open(
                    temporary_path,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                    0o600,
                )
                with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                    handle.write(payload)
                    handle.flush()
                    os.fsync(handle.fileno())
                os.replace(temporary_path, path)
                try:
                    os.chmod(path, 0o600)
                except OSError:
                    pass
            except OSError as exc:
                try:
                    os.unlink(temporary_path)
                except OSError:
                    pass
                raise BridgeError(
                    f"cannot persist checkpoint {path}: {exc}", retryable=False
                )
        return path

    def all(self):
        with self._lock:
            try:
                names = sorted(
                    name
                    for name in os.listdir(self.directory)
                    if name.startswith("checkpoint-") and name.endswith(".json")
                )
            except OSError:
                return []
        checkpoints = []
        for name in names:
            key = name[len("checkpoint-") : -len(".json")]
            checkpoint = self.load(key)
            if checkpoint is not None:
                checkpoints.append(checkpoint)
        return checkpoints

    def latest_for(self, pod_uid, container_name, exclude_key=None):
        candidates = [
            checkpoint
            for checkpoint in self.all()
            if checkpoint.get("pod_uid") == pod_uid
            and checkpoint.get("container_name") == container_name
            and checkpoint.get("key") != exclude_key
        ]
        if not candidates:
            return None
        return max(
            candidates,
            key=lambda item: (
                item.get("updated_at") or "",
                item.get("created_at") or "",
            ),
        )


class CheckpointTracker:
    """Advance one checkpoint after a log line has been consumed.

    The tracker deliberately updates in memory on every line and persists at a
    bounded interval. A crash can therefore replay a few already-consumed
    lines, which is safe; it can never skip a line that was not consumed.
    """

    def __init__(
        self,
        store,
        checkpoint,
        persist_interval=DEFAULT_CHECKPOINT_PERSIST_SECONDS,
        out=None,
    ):
        self.store = store
        self.checkpoint = dict(checkpoint)
        self.persist_interval = max(0.0, float(persist_interval))
        self.out = out
        self._lock = threading.Lock()
        self._dirty = False
        # Force the first consumed line to create a durable checkpoint even if
        # a burst arrives faster than the persistence interval.
        self._last_persist = float("-inf")
        now = _utc_now_iso()
        self.checkpoint.setdefault("checkpoint_version", CheckpointStore.VERSION)
        self.checkpoint.setdefault("created_at", now)
        self.checkpoint.setdefault("updated_at", now)
        self.checkpoint.setdefault("closed", False)

    def _persist_locked(self):
        try:
            self.store.save(self.checkpoint)
            self._dirty = False
            self._last_persist = time.monotonic()
        except BridgeError as exc:
            if self.out is not None:
                print(f"[!] Checkpoint persistence failed: {exc}", file=self.out)

    def update(self, timestamp, event=None, force=False):
        if timestamp is None:
            return
        with self._lock:
            current = parse_rfc3339_timestamp(
                self.checkpoint.get("last_kube_timestamp")
            )
            dirty = False
            if current is None or timestamp >= current:
                self.checkpoint["last_kube_timestamp"] = (
                    format_rfc3339_timestamp(timestamp, microseconds=True)
                )
                dirty = True
                # Event identity is diagnostic metadata only. It is never used
                # to order events or to compare against the UTC log timestamp.
                if isinstance(event, dict):
                    event_id = event.get("event_id")
                    if isinstance(event_id, str) and event_id:
                        self.checkpoint["last_event_id"] = event_id
                    monotonic = event.get("timestamp_monotonic_ns")
                    if isinstance(monotonic, int) and not isinstance(
                        monotonic, bool
                    ):
                        self.checkpoint[
                            "last_event_timestamp_monotonic_ns"
                        ] = monotonic
            self._dirty = self._dirty or dirty
            if force or (
                self._dirty
                and time.monotonic() - self._last_persist >= self.persist_interval
            ):
                self._persist_locked()

    def persist(self, force=False):
        with self._lock:
            if force or self._dirty:
                self._persist_locked()

    def close(self, reason=None):
        with self._lock:
            self.checkpoint["closed"] = True
            self.checkpoint["closed_at"] = _utc_now_iso()
            self.checkpoint["closed_reason"] = reason or "worker_exit"
            self._persist_locked()

    def mark_tail_recovered(self):
        with self._lock:
            self.checkpoint["tail_recovered"] = True
            self._dirty = True

    @property
    def last_timestamp(self):
        with self._lock:
            return parse_rfc3339_timestamp(
                self.checkpoint.get("last_kube_timestamp")
            )


class KubectlTimestampedStream:
    """Strip and record kubelet timestamps from a ``kubectl logs`` stream.

    Yielding the payload and only then advancing the checkpoint gives the
    intended at-least-once behavior: if the consumer dies while handling a line,
    that line is replayed next time. Malformed timestamps are counted and never
    used for a checkpoint or ``--since-time``.
    """

    def __init__(self, stream, tracker=None, stats=None, out=None, max_warnings=5):
        self.stream = stream
        self.tracker = tracker
        self.stats = stats if stats is not None else {}
        self.out = out
        self.max_warnings = max_warnings
        self.first_timestamp = None
        self.last_timestamp = None
        self.event_lines = 0
        self._warnings = 0

    def __iter__(self):
        try:
            for raw_line in self.stream:
                payload, timestamp, malformed = split_kubectl_log_line(raw_line)
                if malformed:
                    self.stats["malformed_timestamps"] = (
                        self.stats.get("malformed_timestamps", 0) + 1
                    )
                    if self.out is not None and self._warnings < self.max_warnings:
                        self._warnings += 1
                        print(
                            f"[!] Malformed kubelet timestamp; not using it for "
                            f"checkpoint/--since-time: {raw_line.strip()[:160]}",
                            file=self.out,
                            flush=True,
                        )
                if timestamp is None:
                    self.stats["untimestamped_lines"] = (
                        self.stats.get("untimestamped_lines", 0) + 1
                    )
                else:
                    if self.first_timestamp is None:
                        self.first_timestamp = timestamp
                    self.last_timestamp = timestamp

                event = None
                if isinstance(payload, str) and payload.strip().startswith("{"):
                    try:
                        parsed = json.loads(payload)
                    except json.JSONDecodeError:
                        parsed = None
                    if isinstance(parsed, dict):
                        event = parsed
                        self.event_lines += 1

                yield payload

                if timestamp is not None and self.tracker is not None:
                    self.tracker.update(timestamp, event=event)
        finally:
            if self.tracker is not None:
                self.tracker.persist(force=True)


def _normalize_container_id(value):
    if not isinstance(value, str):
        return ""
    value = value.strip()
    if "://" in value:
        value = value.split("://", 1)[1]
    return value


def list_agent_pods(args, env, runner=subprocess.run):
    """List label-selected pods and their container identities.

    Returns only containers with a concrete container ID. A waiting container
    has no stable log identity yet; it is picked up on a later discovery pass
    instead of inventing one.
    """
    command = [
        args.kubectl,
        "get",
        "pods",
        "-n",
        args.namespace,
        "-l",
        args.selector,
        "-o",
        "json",
    ]
    try:
        completed = runner(
            command,
            capture_output=True,
            text=True,
            timeout=args.kubectl_timeout,
            env=env,
        )
    except FileNotFoundError as exc:
        raise BridgeError(f"kubectl executable not found: {args.kubectl}") from exc
    except subprocess.TimeoutExpired as exc:
        raise BridgeError(
            f"kubectl did not answer within {args.kubectl_timeout:g}s"
        ) from exc
    except OSError as exc:
        raise BridgeError(f"could not run kubectl: {exc}") from exc

    if completed.returncode != 0:
        stderr = (completed.stderr or "").strip()
        raise BridgeError(
            f"`{' '.join(command)}` exited {completed.returncode}: "
            f"{stderr or '<no stderr>'}"
        )
    try:
        data = json.loads(completed.stdout or "{}")
    except json.JSONDecodeError as exc:
        raise BridgeError(f"kubectl returned invalid pod JSON: {exc}") from exc

    pods = []
    for item in data.get("items", []) or []:
        if not isinstance(item, dict):
            continue
        metadata = item.get("metadata") or {}
        status = item.get("status") or {}
        spec = item.get("spec") or {}
        pod_uid = metadata.get("uid")
        pod_name = metadata.get("name")
        if not pod_uid or not pod_name:
            continue
        containers = []
        for container_status in status.get("containerStatuses", []) or []:
            if not isinstance(container_status, dict):
                continue
            name = container_status.get("name")
            if not name:
                continue
            container_id = _normalize_container_id(
                container_status.get("containerID")
            )
            if not container_id:
                continue
            try:
                restart_count = int(container_status.get("restartCount") or 0)
            except (TypeError, ValueError):
                restart_count = 0
            state = container_status.get("state") or {}
            containers.append(
                {
                    "name": name,
                    "container_id": container_id,
                    "restart_count": restart_count,
                    "state": state,
                }
            )
        containers.sort(key=lambda item: item["name"])
        if not containers:
            continue
        pods.append(
            {
                "name": pod_name,
                "uid": pod_uid,
                "namespace": metadata.get("namespace") or args.namespace,
                "node": spec.get("nodeName"),
                "phase": status.get("phase"),
                "containers": containers,
            }
        )
    return pods


def build_pod_log_command(
    args,
    pod_name,
    container_name=None,
    since=None,
    previous=False,
    follow=True,
):
    """Build one pod/container log command with a validated RFC3339 filter."""
    command = [
        args.kubectl,
        "logs",
        "-n",
        args.namespace,
        pod_name,
    ]
    if container_name:
        command.extend(["-c", container_name])
    command.append("--timestamps=true")
    if previous:
        command.append("--previous")
    if since is not None:
        if not isinstance(since, datetime.datetime) or since.tzinfo is None:
            raise ValueError("--since-time requires a timezone-aware datetime")
        # Only correctly formatted RFC3339 text is ever passed to kubectl.
        command.append(f"--since-time={format_rfc3339_timestamp(since)}")
    if follow and not previous:
        command.append("-f")
    return command


def _looks_not_found(text):
    lowered = (text or "").lower()
    return any(
        token in lowered
        for token in ("not found", "notfound", "no such", "does not exist")
    )


class PodLogWorker:
    """One independent log stream for one pod/container identity."""

    def __init__(
        self,
        pod,
        container,
        args,
        env,
        spool,
        checkpoints,
        ledger,
        out=None,
        popen=subprocess.Popen,
        sleep=time.sleep,
        post=forward_event,
        consume=stream_events,
        probe=None,
    ):
        self.pod = pod
        self.container = container
        self.args = args
        self.env = env
        self.spool = spool
        self.checkpoints = checkpoints
        self.ledger = ledger
        self.out = out
        self.popen = popen
        self.sleep = sleep
        self.post = post
        self.consume = consume
        self.probe = probe

        self.pod_uid = pod["uid"]
        self.pod_name = pod["name"]
        self.namespace = pod.get("namespace") or args.namespace
        self.node = pod.get("node")
        self.container_name = container.get("name") or ""
        self.container_id = container.get("container_id") or ""
        self.restart_count = int(container.get("restart_count") or 0)
        self.identity = self.container_id or f"restart-{self.restart_count}"
        self.key = CheckpointStore.key(
            self.pod_uid, self.container_name, self.identity
        )

        existing = checkpoints.load(self.key)
        if existing is not None:
            # This worker is about to follow the container again, so any
            # previous "tail recovered" or "closed" marker is stale. Keeping it
            # would make a later container restart skip its --previous replay.
            existing = dict(existing)
            existing["tail_recovered"] = False
            existing["closed"] = False
            existing["closed_at"] = None
            existing["closed_reason"] = None
            try:
                checkpoints.save(existing)
            except BridgeError as exc:
                if out is not None:
                    print(
                        f"[!] Could not reopen checkpoint {self.key}: {exc}",
                        file=out,
                    )
        self.checkpoint = existing or self._new_checkpoint()
        self.tracker = CheckpointTracker(
            checkpoints,
            self.checkpoint,
            persist_interval=args.checkpoint_persist_interval,
            out=out,
        )
        self.stats = {
            "received": 0,
            "delivered": 0,
            "duplicates": 0,
            "replayed": 0,
            "lost": 0,
            "spooled": 0,
            "spool_errors": 0,
            "quarantined": 0,
            "parse_errors": 0,
            "schema_errors": 0,
            "delivery_errors": 0,
            "retries": 0,
            "malformed_timestamps": 0,
            "untimestamped_lines": 0,
            "streams": 0,
            "reconnects": 0,
            "clean_exits": 0,
            "stream_errors": 0,
            "source_unavailable": 0,
            "container_replaced": 0,
            "previous_log_replays": 0,
            "worker_started": 0,
            "worker_stopped": 0,
        }
        self.stop_event = threading.Event()
        self.stop_reason = None
        self._process = None
        self._process_lock = threading.Lock()
        self._thread = None
        self._previous_attempted = False
        self._final_drained = False
        self._source_unavailable = False
        self._timed_out = False
        self._reported = False

    def _new_checkpoint(self):
        now = _utc_now_iso()
        return {
            "checkpoint_version": CheckpointStore.VERSION,
            "key": self.key,
            "pod_uid": self.pod_uid,
            "pod_name": self.pod_name,
            "namespace": self.namespace,
            "node": self.node,
            "container_name": self.container_name,
            "container_id": self.container_id,
            "container_restart_count": self.restart_count,
            "last_kube_timestamp": None,
            "last_event_id": None,
            "last_event_timestamp_monotonic_ns": None,
            "created_at": now,
            "updated_at": now,
            "closed": False,
            "closed_at": None,
            "closed_reason": None,
            "tail_recovered": False,
        }

    def start(self):
        self._thread = threading.Thread(
            target=self.run,
            name=f"qfense-pod-{self.pod_name}-{self.container_name}".replace(
                "/", "-"
            ),
            daemon=True,
        )
        self._thread.start()
        return self

    def is_alive(self):
        return self._thread is not None and self._thread.is_alive()

    def join(self, timeout=None):
        if self._thread is not None:
            self._thread.join(timeout=timeout)

    def report_stats(self):
        if self._reported:
            return {}
        self._reported = True
        return dict(self.stats)

    def request_stop(self, reason="manager_stopped"):
        self.stop_reason = reason
        self.stop_event.set()
        self._terminate_process()

    def persist_checkpoint(self):
        """Force a dirty checkpoint to disk from the discovery loop.

        A long-lived follow stream may be idle after a burst. Without this
        periodic persist, the in-memory checkpoint would only reach disk when
        the interval happened to elapse on a later line.
        """
        self.tracker.persist(force=True)

    def _terminate_process(self):
        with self._process_lock:
            process = self._process
        if process is None:
            return
        poll = getattr(process, "poll", None)
        if poll is not None:
            try:
                if poll() is not None:
                    return
            except OSError:
                return
        try:
            process.terminate()
        except OSError:
            pass

    def _spawn(self, command):
        with self._process_lock:
            process = self.popen(
                command,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
                env=self.env,
            )
            self._process = process
        return process

    def _clear_process(self, process):
        with self._process_lock:
            if self._process is process:
                self._process = None

    def _drain_stderr(self, process, sink):
        try:
            for line in process.stderr or ():
                line = line.rstrip()
                if line:
                    sink.append(line)
                    if self.out is not None:
                        print(
                            f"[!] kubectl {self.pod_name}/{self.container_name}: "
                            f"{line}",
                            file=self.out,
                            flush=True,
                        )
        except (OSError, ValueError):
            pass

    def _run_process(self, command, label, replay, timeout=0.0, tracker=None):
        self._timed_out = False
        try:
            process = self._spawn(command)
        except FileNotFoundError:
            return 127, None, {}, "kubectl executable not found", False
        except OSError as exc:
            return 127, None, {}, f"could not start kubectl: {exc}", False

        stderr_lines = []
        stderr_thread = threading.Thread(
            target=self._drain_stderr,
            args=(process, stderr_lines),
            daemon=True,
        )
        stderr_thread.start()

        timer = None
        if timeout and timeout > 0:
            def on_timeout():
                self._timed_out = True
                self._terminate_process()

            timer = threading.Timer(timeout, on_timeout)
            timer.daemon = True
            timer.start()

        wrapper = KubectlTimestampedStream(
            process.stdout,
            tracker=tracker,
            stats=self.stats,
            out=self.out,
        )
        stream_stats = {}
        try:
            stream_stats = self.consume(
                wrapper,
                self.args.dashboard_url,
                source=self.args.source,
                timeout=self.args.http_timeout,
                post=self.post,
                retries=self.args.max_retries,
                retry_backoff=self.args.retry_backoff,
                retry_backoff_max=self.args.retry_backoff_max,
                sleep=self.sleep,
                spool=self.spool,
            )
        except Exception as exc:  # defensive: a stream must not kill the worker
            self.stats["stream_errors"] += 1
            if self.out is not None:
                print(
                    f"[!] {label} stream error for "
                    f"{self.pod_name}/{self.container_name}: {exc}",
                    file=self.out,
                    flush=True,
                )
            self._terminate_process()
        finally:
            try:
                return_code = process.wait()
            except Exception:
                return_code = 1
            if timer is not None:
                timer.cancel()
            stderr_thread.join(timeout=2.0)
            self._clear_process(process)

        if not isinstance(stream_stats, dict):
            stream_stats = {}
        _merge_stats(self.stats, stream_stats)
        if replay:
            self.stats["replayed"] += int(stream_stats.get("received", 0))
        return (
            return_code,
            wrapper,
            stream_stats,
            "\n".join(stderr_lines),
            self._timed_out,
        )

    def _close_previous(self, previous, recovered, reason):
        updated = dict(previous)
        updated["closed"] = True
        updated["closed_at"] = _utc_now_iso()
        updated["closed_reason"] = reason
        updated["previous_logs_recovered"] = bool(recovered)
        try:
            self.checkpoints.save(updated)
        except BridgeError as exc:
            if self.out is not None:
                print(f"[!] Could not close previous checkpoint: {exc}", file=self.out)

    def _recover_previous(self):
        if self._previous_attempted:
            return
        self._previous_attempted = True

        own_timestamp = self.tracker.last_timestamp
        if own_timestamp is not None:
            return

        previous = self.checkpoints.latest_for(
            self.pod_uid, self.container_name, exclude_key=self.key
        )
        if not previous:
            return

        previous_timestamp = parse_rfc3339_timestamp(
            previous.get("last_kube_timestamp")
        )
        if previous_timestamp is None:
            self._close_previous(
                previous, recovered=False, reason="no_previous_timestamp"
            )
            return

        if previous.get("tail_recovered") is True:
            self._close_previous(
                previous, recovered=True, reason="tail_already_recovered"
            )
            return

        overlap = datetime.timedelta(seconds=self.args.overlap_seconds)
        since = previous_timestamp - overlap
        if self.out is not None:
            print(
                f"[*] Recovering previous container logs for "
                f"{self.pod_name}/{self.container_name} from "
                f"{format_rfc3339_timestamp(since)} "
                f"(checkpoint {format_rfc3339_timestamp(previous_timestamp)})",
                file=self.out,
                flush=True,
            )
        attempts = max(1, int(self.args.previous_log_attempts))
        previous_tracker = CheckpointTracker(
            self.checkpoints,
            previous,
            persist_interval=self.args.checkpoint_persist_interval,
            out=self.out,
        )
        last_stderr = ""
        return_code = 1
        wrapper = None
        timed_out = False
        for attempt in range(attempts):
            command = build_pod_log_command(
                self.args,
                self.pod_name,
                self.container_name,
                since=since,
                previous=True,
                follow=False,
            )
            (
                return_code,
                wrapper,
                _stream_stats,
                last_stderr,
                timed_out,
            ) = self._run_process(
                command,
                "previous",
                replay=True,
                timeout=self.args.recovery_timeout,
                tracker=previous_tracker,
            )
            self.stats["previous_log_replays"] += 1
            if return_code == 0:
                break
            if attempt + 1 < attempts and self.stop_event.wait(
                self.args.previous_log_retry_delay
            ):
                break

        if return_code != 0 and self.stop_reason == "manager_stopped":
            # A normal shutdown is not evidence that the previous log is
            # permanently unavailable. Leave the window for the next process.
            self._close_previous(
                previous_tracker.checkpoint,
                recovered=False,
                reason="manager_stopped",
            )
            return

        self._close_previous(
            previous_tracker.checkpoint,
            recovered=return_code == 0,
            reason=(
                "previous_logs_replayed"
                if return_code == 0
                else "previous_logs_unavailable"
            ),
        )

        if return_code == 0:
            if (
                wrapper is not None
                and wrapper.first_timestamp is not None
                and wrapper.first_timestamp > previous_timestamp + overlap
            ):
                self.ledger.record(
                    "previous_container_gap",
                    pod_uid=self.pod_uid,
                    pod_name=self.pod_name,
                    namespace=self.namespace,
                    node=self.node,
                    container_name=self.container_name,
                    container_id=self.container_id,
                    from_timestamp=format_rfc3339_timestamp(previous_timestamp),
                    to_timestamp=format_rfc3339_timestamp(
                        wrapper.first_timestamp
                    ),
                    overlap_seconds=self.args.overlap_seconds,
                    note="previous container log did not cover the checkpoint window",
                )
            return

        self.ledger.record(
            "previous_logs_unavailable",
            pod_uid=self.pod_uid,
            pod_name=self.pod_name,
            namespace=self.namespace,
            node=self.node,
            container_name=self.container_name,
            container_id=self.container_id,
            from_timestamp=format_rfc3339_timestamp(previous_timestamp),
            to_timestamp=_utc_now_iso(),
            overlap_seconds=self.args.overlap_seconds,
            timed_out=timed_out,
            note=(last_stderr or "kubectl logs --previous unavailable")[-500:],
        )

    def _follow(self):
        failures = 0
        first_stream = True
        overlap = datetime.timedelta(seconds=self.args.overlap_seconds)

        while not self.stop_event.is_set():
            if not first_stream:
                delay = min(
                    self.args.reconnect_delay * (2 ** min(failures, 5)),
                    self.args.reconnect_delay_max,
                )
                self._wait(delay)
                if self.stop_event.is_set():
                    break
            first_stream = False

            checkpoint = self.tracker.checkpoint
            last_timestamp = parse_rfc3339_timestamp(
                checkpoint.get("last_kube_timestamp")
            )
            if (
                checkpoint.get("last_kube_timestamp")
                and last_timestamp is None
            ):
                self.ledger.record(
                    "invalid_checkpoint_timestamp",
                    unrecoverable=False,
                    pod_uid=self.pod_uid,
                    pod_name=self.pod_name,
                    container_name=self.container_name,
                    note="checkpoint timestamp was not valid RFC3339; full replay",
                )
            since = last_timestamp - overlap if last_timestamp else None
            replay = since is not None
            if replay and self.out is not None:
                print(
                    f"[*] Replaying {self.pod_name}/{self.container_name} from "
                    f"{format_rfc3339_timestamp(since)} "
                    f"(checkpoint {format_rfc3339_timestamp(last_timestamp)}, "
                    f"overlap {self.args.overlap_seconds:g}s)",
                    file=self.out,
                    flush=True,
                )

            command = build_pod_log_command(
                self.args,
                self.pod_name,
                self.container_name,
                since=since,
                previous=False,
                follow=True,
            )
            (
                return_code,
                wrapper,
                stream_stats,
                stderr_text,
                timed_out,
            ) = self._run_process(
                command, "follow", replay=replay, tracker=self.tracker
            )
            self.stats["streams"] += 1

            # Record a retention/rotation gap using the checkpoint from before
            # this stream. It must be evaluated even on a normal stop: the
            # consumer may already have delivered the surviving tail, which
            # would otherwise hide the missing window from a later final drain.
            if (
                replay
                and last_timestamp is not None
                and wrapper is not None
                and wrapper.first_timestamp is not None
                and wrapper.first_timestamp > last_timestamp + overlap
            ):
                self.ledger.record(
                    "source_log_gap",
                    pod_uid=self.pod_uid,
                    pod_name=self.pod_name,
                    namespace=self.namespace,
                    node=self.node,
                    container_name=self.container_name,
                    container_id=self.container_id,
                    from_timestamp=format_rfc3339_timestamp(last_timestamp),
                    to_timestamp=format_rfc3339_timestamp(
                        wrapper.first_timestamp
                    ),
                    overlap_seconds=self.args.overlap_seconds,
                    note="source log did not retain the checkpoint window",
                )

            if self.stop_event.is_set():
                break

            # The manager also detects a replacement, but a pod/container can
            # restart between discovery passes. Do not let this worker attach a
            # newly started container's log to the old container checkpoint.
            if self.probe is not None:
                try:
                    current = self.probe(
                        self.pod_uid, self.pod_name, self.container_name
                    )
                except Exception:  # a probe failure is not evidence of change
                    current = None
                if current is not None and current != self.container_id:
                    self.stats["container_replaced"] += 1
                    if self.stop_reason is None:
                        self.stop_reason = "container_replaced"
                    break

            if return_code != 0 and _looks_not_found(stderr_text):
                self._source_unavailable = True
                self.stats["source_unavailable"] += 1
                if self.stop_reason is None:
                    self.stop_reason = "source_unavailable"
                break

            if return_code == 0:
                self.stats["clean_exits"] += 1
                if self.args.stop_on_clean_exit:
                    break
            else:
                self.stats["stream_errors"] += 1

            if int(stream_stats.get("received", 0)) > 0 or return_code == 0:
                failures = 0
            else:
                failures += 1
            self.stats["reconnects"] += 1

    def _final_drain(self):
        if self._final_drained:
            return
        self._final_drained = True
        if self.stop_reason is None and not self._source_unavailable:
            return

        last_timestamp = self.tracker.last_timestamp
        if last_timestamp is None:
            return
        overlap = datetime.timedelta(seconds=self.args.overlap_seconds)
        since = last_timestamp - overlap
        # After a container replacement the current pod log belongs to the new
        # container; the old tail must be read with --previous.
        replaced = self.stop_reason == "container_replaced"
        command = build_pod_log_command(
            self.args,
            self.pod_name,
            self.container_name,
            since=since,
            previous=replaced,
            follow=False,
        )
        if replaced and self.out is not None:
            print(
                f"[*] Draining previous container logs for "
                f"{self.pod_name}/{self.container_name} from "
                f"{format_rfc3339_timestamp(since)} "
                f"(checkpoint {format_rfc3339_timestamp(last_timestamp)})",
                file=self.out,
                flush=True,
            )
        (
            return_code,
            wrapper,
            _stream_stats,
            stderr_text,
            timed_out,
        ) = self._run_process(
            command,
            "final",
            replay=True,
            timeout=self.args.recovery_timeout,
            tracker=self.tracker,
        )

        if return_code == 0:
            if (
                wrapper is not None
                and wrapper.first_timestamp is not None
                and wrapper.first_timestamp > last_timestamp + overlap
            ):
                self.ledger.record(
                    "source_log_gap",
                    pod_uid=self.pod_uid,
                    pod_name=self.pod_name,
                    namespace=self.namespace,
                    node=self.node,
                    container_name=self.container_name,
                    container_id=self.container_id,
                    from_timestamp=format_rfc3339_timestamp(last_timestamp),
                    to_timestamp=format_rfc3339_timestamp(
                        wrapper.first_timestamp
                    ),
                    overlap_seconds=self.args.overlap_seconds,
                    note="final drain did not retain the checkpoint window",
                )
            self.tracker.mark_tail_recovered()
            self.tracker.persist(force=True)
            return

        if self.stop_reason == "container_replaced":
            # The replacement worker owns the --previous retry. Leaving
            # tail_recovered unset lets it run and record the authoritative
            # gap if the previous log really is unavailable.
            self.stats["previous_drain_failed"] = (
                self.stats.get("previous_drain_failed", 0) + 1
            )
            if self.out is not None:
                print(
                    f"[!] Previous-container tail drain for "
                    f"{self.pod_name}/{self.container_name} failed; the "
                    f"replacement worker will retry --previous",
                    file=self.out,
                    flush=True,
                )
            return

        if self.stop_reason in ("pod_deleted", "source_unavailable"):
            self.ledger.record(
                "pod_deleted_before_replay"
                if self.stop_reason == "pod_deleted"
                else "source_unavailable_after_checkpoint",
                pod_uid=self.pod_uid,
                pod_name=self.pod_name,
                namespace=self.namespace,
                node=self.node,
                container_name=self.container_name,
                container_id=self.container_id,
                from_timestamp=format_rfc3339_timestamp(last_timestamp),
                to_timestamp=_utc_now_iso(),
                overlap_seconds=self.args.overlap_seconds,
                timed_out=timed_out,
                note=(stderr_text or "final drain failed")[-500:],
            )
        elif self.stop_reason == "manager_stopped" and return_code != 0:
            self.ledger.record(
                "final_drain_failed",
                unrecoverable=False,
                pod_uid=self.pod_uid,
                pod_name=self.pod_name,
                namespace=self.namespace,
                node=self.node,
                container_name=self.container_name,
                container_id=self.container_id,
                from_timestamp=format_rfc3339_timestamp(last_timestamp),
                to_timestamp=_utc_now_iso(),
                timed_out=timed_out,
                note=(stderr_text or "final drain failed")[-500:],
            )

    def _wait(self, delay):
        if delay <= 0:
            return
        if self.sleep is time.sleep:
            self.stop_event.wait(delay)
        else:
            self.sleep(delay)

    def run(self):
        self.stats["worker_started"] += 1
        try:
            self._recover_previous()
            if not self.stop_event.is_set():
                self._follow()
        finally:
            self._final_drain()
            self.tracker.close(reason=self.stop_reason or "worker_exit")
            self.stats["worker_stopped"] += 1


class PodStreamManager:
    """Discover agent pods and run one checkpointed stream per container."""

    def __init__(
        self,
        args,
        env,
        spool=None,
        checkpoints=None,
        ledger=None,
        out=None,
        runner=subprocess.run,
        popen=subprocess.Popen,
        sleep=time.sleep,
        post=forward_event,
        consume=stream_events,
        worker_factory=PodLogWorker,
    ):
        self.args = args
        self.env = env
        self.out = out or sys.stdout
        self.runner = runner
        self.popen = popen
        self.sleep = sleep
        self.post = post
        self.consume = consume
        self.worker_factory = worker_factory
        self.spool = spool if spool is not None else make_spool(args)
        self.checkpoints = checkpoints or CheckpointStore(args.checkpoint_dir)
        self.ledger = ledger or RecoveryLedger(
            os.path.join(args.checkpoint_dir, "recovery-gaps.jsonl"),
            out=self.out,
        )
        self.workers = {}
        self._lock = threading.RLock()
        self.stop_event = threading.Event()
        self.totals = {
            "received": 0,
            "delivered": 0,
            "duplicates": 0,
            "replayed": 0,
            "lost": 0,
            "spooled": 0,
            "spool_errors": 0,
            "quarantined": 0,
            "parse_errors": 0,
            "schema_errors": 0,
            "delivery_errors": 0,
            "retries": 0,
            "malformed_timestamps": 0,
            "untimestamped_lines": 0,
            "streams": 0,
            "reconnects": 0,
            "clean_exits": 0,
            "stream_errors": 0,
            "source_unavailable": 0,
            "previous_log_replays": 0,
            "workers_started": 0,
            "workers_stopped": 0,
            "unrecoverable_gaps": 0,
            "gaps": 0,
        }

    def _merge_worker(self, worker):
        stats = worker.report_stats()
        if not stats:
            return
        if "worker_started" in stats:
            self.totals["workers_started"] += stats.pop("worker_started")
        if "worker_stopped" in stats:
            self.totals["workers_stopped"] += stats.pop("worker_stopped")
        _merge_stats(self.totals, stats)

    def drain_finished(self):
        with self._lock:
            for key, worker in list(self.workers.items()):
                if worker.is_alive():
                    continue
                self._merge_worker(worker)
                self.workers.pop(key, None)

    def _probe_container_id(self, pod_uid, pod_name, container_name):
        """Return the current container identity, or None if unknown."""
        try:
            pods = list_agent_pods(self.args, self.env, runner=self.runner)
        except Exception:
            return None
        for pod in pods:
            if pod.get("uid") != pod_uid or pod.get("name") != pod_name:
                continue
            for container in pod.get("containers", []):
                if container.get("name") == container_name:
                    return container.get("container_id") or None
        return None

    def discover_once(self):
        pods = list_agent_pods(self.args, self.env, runner=self.runner)
        desired = {}
        current_uids = set()
        for pod in pods:
            current_uids.add(pod["uid"])
            for container in pod.get("containers", []):
                key = CheckpointStore.key(
                    pod["uid"],
                    container.get("name") or "",
                    container.get("container_id")
                    or f"restart-{container.get('restart_count', 0)}",
                )
                desired[key] = (pod, container)

        with self._lock:
            # Stop removed streams first so a container restart cannot have the
            # old worker's final drain racing the new worker's --previous replay.
            removed = []
            for key, worker in list(self.workers.items()):
                if key in desired:
                    continue
                reason = (
                    "pod_deleted"
                    if worker.pod_uid not in current_uids
                    else "container_replaced"
                )
                worker.request_stop(reason)
                removed.append(worker)
            for worker in removed:
                worker.join(timeout=self.args.recovery_timeout + 5.0)

            self.drain_finished()

            for key, (pod, container) in desired.items():
                existing = self.workers.get(key)
                if existing is not None and existing.is_alive():
                    continue
                if existing is not None:
                    self._merge_worker(existing)
                    self.workers.pop(key, None)
                worker = self.worker_factory(
                    pod,
                    container,
                    self.args,
                    self.env,
                    self.spool,
                    self.checkpoints,
                    self.ledger,
                    out=self.out,
                    popen=self.popen,
                    sleep=self.sleep,
                    post=self.post,
                    consume=self.consume,
                    probe=self._probe_container_id,
                )
                self.workers[key] = worker
                worker.start()

            for worker in self.workers.values():
                if worker.is_alive() and hasattr(worker, "persist_checkpoint"):
                    worker.persist_checkpoint()
        return desired

    def _flush(self, label):
        if self.spool is None:
            return
        flushed = flush_spool(
            self.spool,
            self.args.dashboard_url,
            timeout=self.args.http_timeout,
            post=self.post,
            retries=self.args.max_retries,
            backoff=self.args.retry_backoff,
            backoff_max=self.args.retry_backoff_max,
            sleep=self.sleep,
            out=self.out,
        )
        if flushed["delivered"] or flushed["deferred"] or flushed["quarantined"]:
            print(f"[*] Spool flush {label}: {flushed}", file=self.out, flush=True)

    def stop(self, reason="manager_stopped"):
        self.stop_event.set()
        with self._lock:
            workers = list(self.workers.values())
        for worker in workers:
            worker.request_stop(reason)
        for worker in workers:
            worker.join(timeout=self.args.recovery_timeout + 5.0)
        self.drain_finished()

    def run(self):
        print(
            f"[*] Per-pod recovery: overlap={self.args.overlap_seconds:g}s "
            f"discovery={self.args.pod_discovery_interval:g}s "
            f"checkpoints={self.checkpoints.directory}",
            file=self.out,
            flush=True,
        )
        self._flush("before streaming")
        flusher = None
        if self.spool is not None and self.args.spool_flush_interval > 0:
            flusher = SpoolFlusher(
                lambda: flush_spool(
                    self.spool,
                    self.args.dashboard_url,
                    timeout=self.args.http_timeout,
                    post=self.post,
                    retries=self.args.max_retries,
                    backoff=self.args.retry_backoff,
                    backoff_max=self.args.retry_backoff_max,
                    sleep=self.sleep,
                    out=self.out,
                ),
                self.args.spool_flush_interval,
                out=self.out,
            ).start()

        failures = 0
        return_code = 0
        try:
            while not self.stop_event.is_set():
                try:
                    self.discover_once()
                    failures = 0
                except BridgeError as exc:
                    failures += 1
                    print(
                        f"[!] Pod discovery failed ({failures}): {exc}",
                        file=self.out,
                        flush=True,
                    )
                    if (
                        self.args.discovery_failures_before_exit
                        and failures >= self.args.discovery_failures_before_exit
                    ):
                        return_code = 1
                        break
                self.drain_finished()
                if self.stop_event.wait(self.args.pod_discovery_interval):
                    break
        except KeyboardInterrupt:
            print("[*] Bridge stopped by operator.", file=self.out, flush=True)
        finally:
            self.stop()
            if flusher is not None:
                flusher.stop()
                self.totals["spool_flush_runs"] = flusher.totals["runs"]
                self.totals["spool_flush_delivered"] = flusher.totals["delivered"]
                self.totals["quarantined"] += flusher.totals["quarantined"]
            self._flush("after streaming")
            self.drain_finished()
            if self.spool is not None:
                self.totals["spool_pending"] = self.spool.count()
            self.totals["unrecoverable_gaps"] = self.ledger.unrecoverable_total
            self.totals["recovery_warnings"] = (
                self.ledger.total - self.ledger.unrecoverable_total
            )
            self.totals["gaps"] = self.totals["unrecoverable_gaps"]
            self.totals["gap_kinds"] = dict(self.ledger.counts)
            print(
                f"[*] Recovery summary: {self.totals}",
                file=self.out,
                flush=True,
            )
            print(
                f"[*] Recovery ledger: {self.ledger.path}",
                file=self.out,
                flush=True,
            )
        return return_code, self.totals


def build_parser():
    parser = argparse.ArgumentParser(
        description="QFense Kubernetes log bridge (JSON mode)"
    )
    parser.add_argument(
        "--kubeconfig",
        help="Path to kubeconfig. If omitted, kubectl's default resolution is used.",
    )
    parser.add_argument("--namespace", default=DEFAULT_NAMESPACE)
    parser.add_argument("--selector", default=DEFAULT_SELECTOR)
    parser.add_argument("--dashboard-url", default=DEFAULT_DASHBOARD_URL)
    parser.add_argument(
        "--ingest-token",
        default=os.environ.get("QFENSE_INGEST_TOKEN"),
        help=(
            "Bearer token sent to the dashboard ingest endpoint. Defaults to "
            "QFENSE_INGEST_TOKEN or the private token file written by "
            "``web_dashboard.py --init-token``."
        ),
    )
    parser.add_argument(
        "--ingest-token-file",
        default=os.environ.get("QFENSE_INGEST_TOKEN_FILE"),
        help="Read the ingest token from this private file instead.",
    )
    parser.add_argument("--source", default=DEFAULT_SOURCE)
    parser.add_argument("--http-timeout", type=float, default=5.0)
    parser.add_argument(
        "--kubectl",
        default=os.environ.get("KUBECTL", "kubectl"),
        help="kubectl executable (default: kubectl)",
    )
    parser.add_argument("--kubectl-timeout", type=float, default=15.0)
    parser.add_argument(
        "--log-file",
        help="Replay a newline-delimited JSON file instead of reading kubectl logs.",
    )
    parser.add_argument(
        "--max-retries",
        type=int,
        default=2,
        help="Additional delivery attempts after the first failure (default: 2).",
    )
    parser.add_argument(
        "--retry-backoff",
        type=float,
        default=0.5,
        help="Initial retry backoff in seconds (default: 0.5).",
    )
    parser.add_argument(
        "--retry-backoff-max",
        type=float,
        default=10.0,
        help="Maximum retry backoff in seconds (default: 10).",
    )
    parser.add_argument(
        "--spool-dir",
        default=os.environ.get("QFENSE_SPOOL_DIR", DEFAULT_SPOOL_DIR),
        help="Durable outbox directory (default: %(default)s).",
    )
    parser.add_argument(
        "--no-spool",
        action="store_true",
        help="Disable the durable outbox.",
    )
    parser.add_argument(
        "--spool-max-events",
        type=int,
        default=10000,
        help="Maximum events retained in the outbox (default: 10000).",
    )
    parser.add_argument(
        "--spool-flush-interval",
        type=float,
        default=float(os.environ.get("QFENSE_SPOOL_FLUSH_INTERVAL", "30")),
        help=(
            "Seconds between background spool flushes while streaming; "
            "0 disables periodic flushing (default: 30)."
        ),
    )
    parser.add_argument(
        "--reconnect-attempts",
        type=int,
        default=3,
        help="Additional kubectl log-stream reconnects (default: 3).",
    )
    parser.add_argument(
        "--reconnect-delay",
        type=float,
        default=2.0,
        help="Initial reconnect delay in seconds (default: 2).",
    )
    parser.add_argument(
        "--stop-on-clean-exit",
        action="store_true",
        help=(
            "Exit when kubectl logs ends with status 0. By default a clean "
            "stream exit is treated as a pod replacement and reconnected, "
            "because kubectl exits 0 when a followed DaemonSet pod terminates."
        ),
    )
    parser.add_argument(
        "--legacy-label-stream",
        action="store_true",
        help=(
            "Use the old single label-selected kubectl logs stream. It has no "
            "per-pod checkpoint and is kept only for compatibility/debugging."
        ),
    )
    parser.add_argument(
        "--checkpoint-dir",
        default=os.environ.get("QFENSE_CHECKPOINT_DIR", DEFAULT_CHECKPOINT_DIR),
        help="Per-pod/container checkpoint directory (default: %(default)s).",
    )
    parser.add_argument(
        "--overlap-seconds",
        type=float,
        default=float(
            os.environ.get("QFENSE_RECOVERY_OVERLAP", DEFAULT_OVERLAP_SECONDS)
        ),
        help=(
            "Seconds of log replay overlap before the checkpoint. Duplicate "
            "events are removed by event_id (default: %(default)s)."
        ),
    )
    parser.add_argument(
        "--pod-discovery-interval",
        type=float,
        default=float(
            os.environ.get(
                "QFENSE_POD_DISCOVERY_INTERVAL", DEFAULT_POD_DISCOVERY_SECONDS
            )
        ),
        help="Seconds between pod/container discovery passes (default: %(default)s).",
    )
    parser.add_argument(
        "--checkpoint-persist-interval",
        type=float,
        default=float(
            os.environ.get(
                "QFENSE_CHECKPOINT_PERSIST_INTERVAL",
                DEFAULT_CHECKPOINT_PERSIST_SECONDS,
            )
        ),
        help=(
            "Minimum seconds between checkpoint fsyncs; a crash may replay "
            "more lines but never skips one (default: %(default)s)."
        ),
    )
    parser.add_argument(
        "--recovery-timeout",
        type=float,
        default=float(
            os.environ.get(
                "QFENSE_RECOVERY_TIMEOUT", DEFAULT_RECOVERY_TIMEOUT_SECONDS
            )
        ),
        help=(
            "Timeout for a non-follow previous/final log drain in seconds "
            "(default: %(default)s)."
        ),
    )
    parser.add_argument(
        "--reconnect-delay-max",
        type=float,
        default=DEFAULT_RECONNECT_DELAY_MAX,
        help="Maximum per-pod reconnect backoff in seconds (default: %(default)s).",
    )
    parser.add_argument(
        "--previous-log-attempts",
        type=int,
        default=2,
        help=(
            "Attempts to read the previous container log after a restart "
            "(default: 2)."
        ),
    )
    parser.add_argument(
        "--previous-log-retry-delay",
        type=float,
        default=1.0,
        help=(
            "Seconds between previous-container log attempts (default: 1)."
        ),
    )
    parser.add_argument(
        "--discovery-failures-before-exit",
        type=int,
        default=0,
        help=(
            "Exit after this many consecutive discovery failures; 0 retries "
            "forever (default: 0)."
        ),
    )
    return parser


def build_kubectl_log_command(args, follow=True):
    command = [
        args.kubectl,
        "logs",
        "-n",
        args.namespace,
        "-l",
        args.selector,
    ]
    if follow:
        command.append("-f")
    return command


def check_kubernetes_access(args, env, allow_empty=False):
    """Fail visibly before streaming if logs are not reachable.

    ``allow_empty`` is used by the per-pod manager so a DaemonSet rollout that
    momentarily removes the old pod does not kill the bridge. The manager waits
    for discovery to find the replacement pod and resumes from its checkpoints.
    """
    command = [
        args.kubectl,
        "get",
        "pods",
        "-n",
        args.namespace,
        "-l",
        args.selector,
        "-o",
        "name",
    ]
    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=args.kubectl_timeout,
            env=env,
        )
    except FileNotFoundError as exc:
        raise BridgeError(f"kubectl executable not found: {args.kubectl}") from exc
    except subprocess.TimeoutExpired as exc:
        raise BridgeError(
            f"kubectl did not answer within {args.kubectl_timeout:g}s"
        ) from exc

    if completed.returncode != 0:
        stderr = (completed.stderr or "").strip()
        hint = ""
        if not args.kubeconfig:
            hint = " (no --kubeconfig was supplied; kubectl used its default resolution)"
        raise BridgeError(
            "Kubernetes log access unavailable: "
            f"`{' '.join(command)}` exited {completed.returncode}: "
            f"{stderr or '<no stderr>'}{hint}"
        )

    pods = [line.strip() for line in completed.stdout.splitlines() if line.strip()]
    if not pods and not allow_empty:
        raise BridgeError(
            "No agent pods matched "
            f"-n {args.namespace} -l {args.selector}; nothing to stream."
        )
    return pods


def make_spool(args):
    if args.no_spool:
        return None
    return DurableSpool(args.spool_dir, max_events=args.spool_max_events)


def _run_log_file(args):
    try:
        handle = open(args.log_file, "r", encoding="utf-8", errors="replace")
    except OSError as exc:
        print(f"[FATAL] Cannot open log file {args.log_file}: {exc}", file=sys.stderr)
        return 2

    spool = make_spool(args)
    if spool is not None:
        flushed = flush_spool(
            spool,
            args.dashboard_url,
            timeout=args.http_timeout,
            retries=args.max_retries,
            backoff=args.retry_backoff,
            backoff_max=args.retry_backoff_max,
            out=sys.stderr,
        )
        if flushed["delivered"] or flushed["deferred"]:
            print(f"[*] Spool flush before replay: {flushed}", file=sys.stderr)

    with handle:
        stats = stream_events(
            handle,
            args.dashboard_url,
            source=args.source,
            timeout=args.http_timeout,
            retries=args.max_retries,
            retry_backoff=args.retry_backoff,
            retry_backoff_max=args.retry_backoff_max,
            spool=spool,
        )

    if spool is not None:
        flushed = flush_spool(
            spool,
            args.dashboard_url,
            timeout=args.http_timeout,
            retries=args.max_retries,
            backoff=args.retry_backoff,
            backoff_max=args.retry_backoff_max,
            out=sys.stderr,
        )
        if flushed["delivered"] or flushed["deferred"]:
            print(f"[*] Spool flush after replay: {flushed}", file=sys.stderr)
        stats["spool_pending"] = spool.count()

    print(f"[*] Replay complete: {stats}", file=sys.stderr)
    return (
        0
        if stats["delivery_errors"] == 0 and stats["spool_errors"] == 0
        else 1
    )


def follow_kubectl(
    args,
    env,
    popen=subprocess.Popen,
    sleep=time.sleep,
    consume=stream_events,
    post=forward_event,
    out=None,
):
    """Follow kubectl logs, reconnecting after the stream ends unexpectedly."""
    out = out or sys.stderr
    spool = make_spool(args)
    if spool is not None:
        flushed = flush_spool(
            spool,
            args.dashboard_url,
            timeout=args.http_timeout,
            post=post,
            retries=args.max_retries,
            backoff=args.retry_backoff,
            backoff_max=args.retry_backoff_max,
            sleep=sleep,
            out=out,
        )
        if flushed["delivered"] or flushed["deferred"]:
            print(f"[*] Spool flush before streaming: {flushed}", file=out)

    command = build_kubectl_log_command(args)
    total = {
        "received": 0,
        "delivered": 0,
        "parse_errors": 0,
        "schema_errors": 0,
        "delivery_errors": 0,
        "retries": 0,
        "spooled": 0,
        "spool_errors": 0,
        "quarantined": 0,
        "duplicates": 0,
        "reconnects": 0,
    }
    total["reconnects"] = 0
    total["spool_flush_runs"] = 0
    total["spool_flush_delivered"] = 0
    consecutive_failures = 0
    first_stream = True

    flusher = None
    if spool is not None and args.spool_flush_interval > 0:

        def background_flush():
            return flush_spool(
                spool,
                args.dashboard_url,
                timeout=args.http_timeout,
                post=post,
                retries=args.max_retries,
                backoff=args.retry_backoff,
                backoff_max=args.retry_backoff_max,
                sleep=sleep,
                out=out,
            )

        flusher = SpoolFlusher(
            background_flush,
            args.spool_flush_interval,
            out=out,
        ).start()

    try:
        while True:
            if not first_stream:
                # Backoff is driven by the consecutive-failure streak, but a
                # stream that delivered events still gets the base delay.
                step = max(1, consecutive_failures)
                delay = args.reconnect_delay * (2 ** (step - 1))
                print(
                    f"[!] Reconnecting kubectl log stream in {delay:g}s "
                    f"(failure streak {consecutive_failures}/"
                    f"{args.reconnect_attempts})",
                    file=out,
                    flush=True,
                )
                sleep(delay)
            first_stream = False

            try:
                process = popen(
                    command,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    bufsize=1,
                    env=env,
                )
            except FileNotFoundError:
                print(
                    f"[FATAL] kubectl executable not found: {args.kubectl}",
                    file=out,
                )
                return 2, total
            except OSError as exc:
                print(f"[FATAL] Could not start kubectl: {exc}", file=out)
                return 2, total

            def drain_stderr(process=process):
                for line in process.stderr or ():
                    line = line.rstrip()
                    if line:
                        print(f"[!] kubectl: {line}", file=out, flush=True)

            stderr_thread = threading.Thread(target=drain_stderr, daemon=True)
            stderr_thread.start()

            interrupted = False
            try:
                stats = consume(
                    process.stdout,
                    args.dashboard_url,
                    source=args.source,
                    timeout=args.http_timeout,
                    post=post,
                    retries=args.max_retries,
                    retry_backoff=args.retry_backoff,
                    retry_backoff_max=args.retry_backoff_max,
                    sleep=sleep,
                    spool=spool,
                )
            except KeyboardInterrupt:
                interrupted = True
                stats = {}
                process.terminate()

            return_code = process.wait()
            stderr_thread.join(timeout=2.0)

            for key in total:
                if key in stats:
                    total[key] += stats[key]

            if interrupted:
                print("[*] Bridge stopped by operator.", file=out)
                return 0, total

            if spool is not None:
                flushed = flush_spool(
                    spool,
                    args.dashboard_url,
                    timeout=args.http_timeout,
                    post=post,
                    retries=args.max_retries,
                    backoff=args.retry_backoff,
                    backoff_max=args.retry_backoff_max,
                    sleep=sleep,
                    out=out,
                )
                if flushed["delivered"] or flushed["deferred"]:
                    print(
                        f"[*] Spool flush after stream exit: {flushed}", file=out
                    )

            # A stream that delivered at least one event was useful. Reset the
            # failure streak so three healthy reconnects over the bridge's
            # lifetime do not exhaust a budget meant for consecutive failures.
            stream_succeeded = return_code == 0 or int(
                stats.get("received", 0)
            ) > 0
            if stream_succeeded:
                if consecutive_failures:
                    print(
                        "[*] kubectl log stream recovered; reconnect budget reset",
                        file=out,
                    )
                consecutive_failures = 0
            else:
                consecutive_failures += 1

            if return_code != 0:
                print(
                    f"[!] kubectl log stream exited with status {return_code}",
                    file=out,
                    flush=True,
                )

            # kubectl logs -f exits 0 when the followed pod terminates. During
            # a DaemonSet rollout that is a normal replacement, not an operator
            # shutdown, so reconnect by default. Operator interrupts are
            # handled above and return without reaching this point.
            if return_code == 0 and args.stop_on_clean_exit:
                break

            if consecutive_failures > args.reconnect_attempts:
                print(
                    f"[FATAL] kubectl log stream exited with status {return_code} "
                    "and reconnect attempts are exhausted",
                    file=out,
                )
                return (return_code if return_code > 0 else 2), total

            total["reconnects"] += 1
    finally:
        if flusher is not None:
            flusher.stop()
            total["spool_flush_runs"] += flusher.totals["runs"]
            total["spool_flush_delivered"] += flusher.totals["delivered"]
            if flusher.totals["quarantined"]:
                total["quarantined"] += flusher.totals["quarantined"]

    if spool is not None:
        total["spool_pending"] = spool.count()
    print(f"[*] Bridge summary: {total}", file=out)
    return (
        0
        if total["delivery_errors"] == 0 and total["spool_errors"] == 0
        else 1
    ), total


def main(argv=None):
    args = build_parser().parse_args(argv)

    if getattr(args, "ingest_token", None):
        os.environ["QFENSE_INGEST_TOKEN"] = args.ingest_token
    if getattr(args, "ingest_token_file", None):
        os.environ["QFENSE_INGEST_TOKEN_FILE"] = args.ingest_token_file
    reset_ingest_token_cache()

    env = os.environ.copy()
    if args.kubeconfig:
        if not os.path.isfile(args.kubeconfig):
            print(
                f"[FATAL] kubeconfig not found: {args.kubeconfig}",
                file=sys.stderr,
            )
            return 2
        env["KUBECONFIG"] = args.kubeconfig

    print("[*] Starting QFense Kubernetes log bridge (JSON mode)...", flush=True)

    if args.log_file:
        return _run_log_file(args)

    try:
        pods = check_kubernetes_access(
            args, env, allow_empty=not args.legacy_label_stream
        )
    except BridgeError as exc:
        print(f"[FATAL] {exc}", file=sys.stderr)
        return 2

    print(
        f"[*] Kubernetes log access OK; streaming {len(pods)} agent pod(s) "
        f"from namespace {args.namespace}.",
        flush=True,
    )

    if args.overlap_seconds < 0:
        print("[FATAL] --overlap-seconds must be non-negative", file=sys.stderr)
        return 2
    if args.pod_discovery_interval <= 0:
        print(
            "[FATAL] --pod-discovery-interval must be positive", file=sys.stderr
        )
        return 2
    if args.previous_log_attempts < 1:
        print(
            "[FATAL] --previous-log-attempts must be at least 1", file=sys.stderr
        )
        return 2

    if args.legacy_label_stream:
        print(
            "[*] Legacy label-selected stream requested; per-pod checkpoints "
            "are disabled.",
            flush=True,
        )
        return_code, _stats = follow_kubectl(args, env)
        return return_code

    manager = PodStreamManager(args, env)
    return_code, _stats = manager.run()
    return return_code


if __name__ == "__main__":
    sys.exit(main())
