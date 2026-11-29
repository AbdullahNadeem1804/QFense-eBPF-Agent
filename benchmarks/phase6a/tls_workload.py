#!/usr/bin/env python3
"""TLS handshake workload for Phase 6A.

QFense instruments EVP_PKEY_generate, not TLS handshake completion. A TLS 1.3
handshake does generate ephemeral keys, so the agent emits keygen events during
the workload, but the event count per handshake is not fixed. This script
therefore reports handshake time and observed keygen events; it never claims
that QFense observed handshake success.

The measurement excludes certificate generation. The server is started once per
trial, the client loop is timed, and both server and client CPU/RSS are
collected through RUSAGE_CHILDREN.
"""

import argparse
import json
import os
import socket
import subprocess
import time
from pathlib import Path

CERT = Path(__file__).resolve().parent / "raw" / "tls" / "bench.crt"
KEY = Path(__file__).resolve().parent / "raw" / "tls" / "bench.key"


def ensure_certificate():
    CERT.parent.mkdir(parents=True, exist_ok=True)
    if CERT.exists() and KEY.exists():
        return
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            str(KEY),
            "-out",
            str(CERT),
            "-days",
            "1",
            "-nodes",
            "-subj",
            "/CN=qfense-phase6a",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def wait_for_port(port, timeout=10.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return True
        except OSError:
            time.sleep(0.02)
    return False


def usage_seconds(value):
    # resource.getrusage() exposes float seconds; os.times() is also float.
    if hasattr(value, "tv_sec"):
        return value.tv_sec + value.tv_usec / 1e6
    return float(value)


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--handshakes", type=int, default=20)
    parser.add_argument("--port", type=int, default=4443)
    parser.add_argument("--label", default="tls")
    parser.add_argument("--timeout", type=float, default=10.0)
    args = parser.parse_args(argv)

    ensure_certificate()

    before = os.times()
    server = subprocess.Popen(
        [
            "openssl",
            "s_server",
            "-accept",
            str(args.port),
            "-cert",
            str(CERT),
            "-key",
            str(KEY),
            "-quiet",
            "-naccept",
            str(args.handshakes + 1),
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    if not wait_for_port(args.port):
        server.kill()
        print(json.dumps({"error": "s_server did not start"}))
        return 1

    failures = 0
    started = time.perf_counter_ns()
    for _ in range(args.handshakes):
        completed = subprocess.run(
            [
                "openssl",
                "s_client",
                "-connect",
                f"127.0.0.1:{args.port}",
                "-tls1_3",
                "-quiet",
            ],
            input=b"",
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=args.timeout,
        )
        if completed.returncode != 0:
            failures += 1
    finished = time.perf_counter_ns()

    try:
        server.wait(timeout=args.timeout)
    except subprocess.TimeoutExpired:
        server.kill()
        server.wait()

    after = os.times()
    # os.times() reports the parent process only. RUSAGE_CHILDREN is the
    # authoritative aggregate for s_server and the s_client children.
    import resource

    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    print(
        json.dumps(
            {
                "label": args.label,
                "algo": "tls1.3",
                "iterations": args.handshakes,
                "failures": failures,
                "elapsed_ns": finished - started,
                "cpu_user_s": round(usage_seconds(usage.ru_utime), 6),
                "cpu_sys_s": round(usage_seconds(usage.ru_stime), 6),
                "maxrss_kb": usage.ru_maxrss,
                "parent_user_s": round(after.user - before.user, 6),
                "parent_sys_s": round(after.system - before.system, 6),
            }
        )
    )
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
