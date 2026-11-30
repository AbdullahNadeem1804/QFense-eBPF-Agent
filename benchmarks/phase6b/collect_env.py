#!/usr/bin/env python3
"""Capture the Phase 6B Docker-direct benchmark environment as JSON."""

import argparse
import hashlib
import json
import os
import platform
import shutil
import socket
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

BENCH = Path(__file__).resolve().parent
REPO = BENCH.parents[1]


def run(command, timeout=30):
    try:
        completed = subprocess.run(
            command,
            shell=isinstance(command, str),
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return {
            "command": command
            if isinstance(command, str)
            else " ".join(command),
            "returncode": completed.returncode,
            "stdout": completed.stdout.strip(),
            "stderr": completed.stderr.strip(),
        }
    except Exception as exc:  # pragma: no cover - environment dependent
        return {
            "command": command
            if isinstance(command, str)
            else " ".join(command),
            "error": str(exc),
        }


def read_text(path):
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace").strip()
    except OSError as exc:
        return f"unavailable: {exc}"


def digest(path):
    path = Path(path or "")
    if not path.exists():
        return None
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def cpu_info():
    text = read_text("/proc/cpuinfo")
    model = None
    mhz = []
    for line in text.splitlines():
        if line.startswith("model name") and model is None:
            model = line.split(":", 1)[1].strip()
        if line.startswith("cpu MHz"):
            try:
                mhz.append(float(line.split(":", 1)[1]))
            except ValueError:
                pass
    return {
        "model": model,
        "logical_cpus": os.cpu_count(),
        "cpu_mhz_samples": mhz,
    }


def mem_info():
    values = {}
    for line in read_text("/proc/meminfo").splitlines():
        key, _, rest = line.partition(":")
        if rest:
            values[key] = rest.strip()
    return values


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--output", default=str(BENCH / "raw" / "environment.json")
    )
    parser.add_argument(
        "--image", default=os.environ.get("QFENSE_AGENT_IMAGE", "qfense-core:v1")
    )
    args = parser.parse_args()

    filesystems = []
    for path in ("/", "/tmp", "/var/lib/docker", str(BENCH)):
        try:
            usage = shutil.disk_usage(path)
        except OSError:
            continue
        filesystems.append(
            {
                "path": path,
                "total_bytes": usage.total,
                "used_bytes": usage.used,
                "free_bytes": usage.free,
                "used_percent": round(usage.used / usage.total * 100, 2),
            }
        )

    document = {
        "captured_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "hostname": socket.gethostname(),
        "platform": platform.platform(),
        "python": sys.version,
        "uname": run(["uname", "-a"]),
        "os_release": read_text("/etc/os-release"),
        "kernel_cmdline": read_text("/proc/cmdline"),
        "cpu": cpu_info(),
        "memory": mem_info(),
        "cgroup": {
            "version": "2"
            if Path("/sys/fs/cgroup/cgroup.controllers").exists()
            else "1",
            "controllers": read_text("/sys/fs/cgroup/cgroup.controllers"),
        },
        "run_as_root_privileges": os.geteuid() == 0,
        "sysctl": {
            key: run(["sysctl", "-n", key])
            for key in (
                "kernel.unprivileged_bpf_disabled",
                "kernel.perf_event_paranoid",
                "kernel.kptr_restrict",
            )
        },
        "openssl": {
            "version": run(["openssl", "version", "-a"]),
            "binary_path": shutil.which("openssl"),
            "binary_sha256": digest(shutil.which("openssl") or ""),
            "libcrypto_path": "/lib/x86_64-linux-gnu/libcrypto.so.3",
            "libcrypto_sha256": digest("/lib/x86_64-linux-gnu/libcrypto.so.3"),
            "libssl_sha256": digest("/lib/x86_64-linux-gnu/libssl.so.3"),
        },
        "gnutls": {
            "package": run(["dpkg-query", "-W", "-f=${Version}", "libgnutls30"]),
            "library_path": "/usr/lib/x86_64-linux-gnu/libgnutls.so.30",
            "library_sha256": digest(
                "/usr/lib/x86_64-linux-gnu/libgnutls.so.30"
            ),
        },
        "boringssl": {
            "library_path": "/tmp/opencode/contlibs/libcrypto.so",
            "library_sha256": digest("/tmp/opencode/contlibs/libcrypto.so"),
        },
        "go": run(["/tmp/opencode/tools/go/bin/go", "version"]),
        "gcc": run(["gcc", "--version"]),
        "docker": {
            "version": run(["docker", "version", "--format", "{{json .}}"]),
            "info": run(["docker", "info", "--format", "{{json .}}"]),
            "image": run(["docker", "image", "inspect", args.image]),
            "images": run(
                "docker images --format '{{.Repository}}:{{.Tag}} {{.ID}} {{.Size}}'"
            ),
        },
        "loader": {
            "path": str(REPO / "core-agent" / "loader"),
            "sha256": digest(REPO / "core-agent" / "loader"),
            "size": (REPO / "core-agent" / "loader").stat().st_size
            if (REPO / "core-agent" / "loader").exists()
            else None,
        },
        "benchmark_commit": run(["git", "-C", str(REPO), "rev-parse", "HEAD"]),
        "benchmark_status": run(
            ["git", "-C", str(REPO), "status", "--short"]
        ),
        "filesystems": filesystems,
        "loadavg": read_text("/proc/loadavg"),
        "uptime": read_text("/proc/uptime"),
    }

    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
