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


def forward_event(event, dashboard_url, timeout=5.0, session=None):
    """POST one event. Raise BridgeError on transport or HTTP failure.

    Offsets and 5xx responses are retryable. Other 4xx responses are permanent
    request rejections and are not retried.
    """
    session = session or requests
    try:
        response = session.post(dashboard_url, json=event, timeout=timeout)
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
        os.makedirs(self.directory, exist_ok=True)
        os.makedirs(self.failed_directory, exist_ok=True)

    def _paths(self):
        try:
            names = [
                name
                for name in os.listdir(self.directory)
                if name.endswith(".json")
            ]
        except OSError as exc:
            raise BridgeError(f"cannot list spool directory: {exc}", retryable=False)
        return [os.path.join(self.directory, name) for name in sorted(names)]

    def pending(self):
        return self._paths()

    def count(self):
        return len(self._paths())

    def store(self, event):
        if self.count() >= self.max_events:
            raise BridgeError(
                f"durable spool is full ({self.max_events} events)", retryable=False
            )
        name = f"event-{time.time_ns()}-{uuid.uuid4().hex}.json"
        final_path = os.path.join(self.directory, name)
        temporary_path = final_path + ".tmp"
        data = json.dumps(event, sort_keys=True) + "\n"
        try:
            with open(temporary_path, "w", encoding="utf-8") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary_path, final_path)
        except OSError as exc:
            try:
                os.unlink(temporary_path)
            except OSError:
                pass
            raise BridgeError(f"cannot persist event to spool: {exc}", retryable=False)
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
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass
        except OSError as exc:
            raise BridgeError(f"cannot remove delivered spool event: {exc}")

    def quarantine(self, path):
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


def check_kubernetes_access(args, env):
    """Fail visibly before streaming if logs are not reachable."""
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
    if not pods:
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
        pods = check_kubernetes_access(args, env)
    except BridgeError as exc:
        print(f"[FATAL] {exc}", file=sys.stderr)
        return 2

    print(
        f"[*] Kubernetes log access OK; streaming {len(pods)} agent pod(s) "
        f"from namespace {args.namespace}.",
        flush=True,
    )

    return_code, _stats = follow_kubectl(args, env)
    return return_code


if __name__ == "__main__":
    sys.exit(main())
