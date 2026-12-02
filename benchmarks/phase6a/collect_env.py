#!/usr/bin/env python3
"""Capture the Phase 6A benchmark environment as JSON.

The output is deliberately verbose: kernel, CPU, memory, OpenSSL, Kubernetes,
agent image, cgroup version and free disk space. It is written next to the raw
benchmark CSVs so a result can be tied to the machine that produced it.
"""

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


def run(command, timeout=20, env=None):
    try:
        completed = subprocess.run(
            command,
            shell=isinstance(command, str),
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env,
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
    path = Path(path)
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
    flags = ""
    for line in text.splitlines():
        if line.startswith("flags"):
            flags = line.split(":", 1)[1].strip()
            break
    return {
        "model": model,
        "logical_cpus": os.cpu_count(),
        "cpu_mhz_samples": mhz,
        "flags": flags,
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
        "--output",
        default=str(Path(__file__).resolve().parent / "raw" / "environment.json"),
    )
    parser.add_argument("--kubeconfig", default=os.environ.get("KUBECONFIG"))
    args = parser.parse_args()

    env = os.environ.copy()
    if args.kubeconfig:
        env["KUBECONFIG"] = args.kubeconfig

    kube_commands = {
        "kubectl_version": ["kubectl", "version", "--output=json"],
        "kube_node": ["kubectl", "get", "nodes", "-o", "json"],
        "kube_agent_ds": [
            "kubectl",
            "-n",
            "kube-system",
            "get",
            "ds",
            "qfense-agent",
            "-o",
            "json",
        ],
    }
    kube = {}
    for key, command in kube_commands.items():
        result = run(command, env=env)
        kube[key] = result

    agent_pod = run(
        [
            "kubectl",
            "-n",
            "kube-system",
            "get",
            "pods",
            "-l",
            "app=qfense-agent",
            "-o",
            "json",
        ],
        env=env,
    )

    filesystems = []
    for path in ("/", "/tmp", "/var/lib/rancher", "/var/lib/docker"):
        usage = shutil.disk_usage(path)
        filesystems.append(
            {
                "path": path,
                "total_bytes": usage.total,
                "used_bytes": usage.used,
                "free_bytes": usage.free,
                "used_percent": round(usage.used / usage.total * 100, 2),
            }
        )

    docker_images = run(
        "docker images --format '{{.Repository}}:{{.Tag}} {{.ID}} {{.Size}}'"
    )

    document = {
        "captured_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "hostname": socket.gethostname(),
        "platform": platform.platform(),
        "python": sys.version,
        "uname": run(["uname", "-a"]),
        "os_release": read_text("/etc/os-release"),
        "kernel_cmdline": read_text("/proc/cmdline"),
        "virtualization": run(["systemd-detect-virt"]),
        "cpu": cpu_info(),
        "memory": mem_info(),
        "cgroup": {
            "version": "2"
            if Path("/sys/fs/cgroup/cgroup.controllers").exists()
            else "1",
            "controllers": read_text("/sys/fs/cgroup/cgroup.controllers"),
        },
        "openssl": {
            "version": run(["openssl", "version", "-a"]),
            "binary_path": shutil.which("openssl"),
            "binary_sha256": digest(shutil.which("openssl") or ""),
            "libcrypto_path": "/lib/x86_64-linux-gnu/libcrypto.so.3",
            "libcrypto_sha256": digest("/lib/x86_64-linux-gnu/libcrypto.so.3"),
            "libssl_sha256": digest("/lib/x86_64-linux-gnu/libssl.so.3"),
        },
        "gcc": run(["gcc", "--version"]),
        "k3s": run(["k3s", "--version"]),
        "kubectl": kube,
        "agent_pods": agent_pod,
        "docker_images": docker_images,
        "filesystems": filesystems,
        "loadavg": read_text("/proc/loadavg"),
        "uptime": read_text("/proc/uptime"),
        "benchmark_commit": run(["git", "rev-parse", "HEAD"]),
        "benchmark_status": run(["git", "status", "--short"]),
    }

    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
