#!/usr/bin/env python3
"""QFense Kubernetes log bridge.

Reads newline-delimited JSON events emitted by the CO-RE agent from Kubernetes
container logs, adds process/container context, and forwards the events to the
Flask control plane.

Phase 0 keeps the transport simple but makes failures visible: Kubernetes
access, kubectl exit status, malformed input and dashboard HTTP errors are
reported instead of being silently ignored.
"""

import argparse
import json
import os
import re
import subprocess
import sys
import threading

import requests

DEFAULT_NAMESPACE = "kube-system"
DEFAULT_SELECTOR = "app=qfense-agent"
DEFAULT_DASHBOARD_URL = "http://localhost:5000/api/v1/ingest"
DEFAULT_SOURCE = "kubernetes-core-agent"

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


def resolve_container_id(pid, proc_root="/proc"):
    """Resolve a host PID to a container ID, or return an explicit state.

    Returns "Host Process" only when the cgroup path is positively identified as
    a host systemd slice. Unknown or unparsable container cgroups return
    "UNRESOLVED"; they are never guessed to be host processes.
    """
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


def enrich_event(event, source=DEFAULT_SOURCE, resolver=resolve_container_id):
    """Add container and source context without discarding loader provenance."""
    if not isinstance(event, dict):
        raise ValueError("event must be a JSON object")

    enriched = dict(event)
    if not enriched.get("container"):
        enriched["container"] = resolver(enriched.get("pid"))
    if not enriched.get("source"):
        enriched["source"] = source or "unknown"
    return enriched


def forward_event(event, dashboard_url, timeout=5.0, session=None):
    """POST one event. Raise BridgeError on transport or HTTP failure."""
    session = session or requests
    try:
        response = session.post(dashboard_url, json=event, timeout=timeout)
    except requests.RequestException as exc:
        raise BridgeError(f"dashboard request failed: {exc}") from exc

    if response.status_code < 200 or response.status_code >= 300:
        body = (getattr(response, "text", "") or "")[:300]
        raise BridgeError(
            f"dashboard returned HTTP {response.status_code}: {body}"
        )
    return response


def stream_events(
    stream,
    dashboard_url,
    source=DEFAULT_SOURCE,
    timeout=5.0,
    resolver=resolve_container_id,
    post=forward_event,
    out=None,
):
    """Forward every JSON event from an iterable of log lines."""
    out = out or sys.stdout
    stats = {
        "received": 0,
        "delivered": 0,
        "parse_errors": 0,
        "delivery_errors": 0,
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

        stats["received"] += 1
        event = enrich_event(event, source=source, resolver=resolver)
        event_id = event.get("event_id", "<missing>")

        try:
            post(event, dashboard_url, timeout)
        except BridgeError as exc:
            stats["delivery_errors"] += 1
            print(
                f"[!] Delivery failed for event_id={event_id}: {exc}",
                file=out,
                flush=True,
            )
            continue

        stats["delivered"] += 1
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


def _run_log_file(args):
    try:
        handle = open(args.log_file, "r", encoding="utf-8", errors="replace")
    except OSError as exc:
        print(f"[FATAL] Cannot open log file {args.log_file}: {exc}", file=sys.stderr)
        return 2

    with handle:
        stats = stream_events(
            handle,
            args.dashboard_url,
            source=args.source,
            timeout=args.http_timeout,
        )

    print(f"[*] Replay complete: {stats}", file=sys.stderr)
    return 0 if stats["delivery_errors"] == 0 else 1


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

    command = build_kubectl_log_command(args)
    try:
        process = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
            env=env,
        )
    except FileNotFoundError:
        print(f"[FATAL] kubectl executable not found: {args.kubectl}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"[FATAL] Could not start kubectl: {exc}", file=sys.stderr)
        return 2

    def drain_stderr():
        for line in process.stderr:
            line = line.rstrip()
            if line:
                print(f"[!] kubectl: {line}", file=sys.stderr, flush=True)

    stderr_thread = threading.Thread(target=drain_stderr, daemon=True)
    stderr_thread.start()

    interrupted = False
    try:
        stats = stream_events(
            process.stdout,
            args.dashboard_url,
            source=args.source,
            timeout=args.http_timeout,
        )
    except KeyboardInterrupt:
        interrupted = True
        stats = {}
        process.terminate()

    return_code = process.wait()
    stderr_thread.join(timeout=2.0)

    if interrupted:
        print("[*] Bridge stopped by operator.", file=sys.stderr)
        return 0

    print(f"[*] Bridge summary: {stats}", file=sys.stderr)

    if return_code != 0:
        print(
            f"[FATAL] kubectl log stream exited with status {return_code}",
            file=sys.stderr,
        )
        return return_code if return_code > 0 else 2

    return 0 if stats.get("delivery_errors", 0) == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
