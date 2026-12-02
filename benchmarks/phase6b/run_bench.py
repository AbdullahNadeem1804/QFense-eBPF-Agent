#!/usr/bin/env python3
"""Phase 6B paired workload benchmark.

Every recorded trial runs the same real workload binary with the loader
container stopped (baseline) or running (agent). Pair order is randomized with
a recorded seed. One unrecorded warm-up per mode precedes the ten pairs.

Covered:
  * one workload per supported adapter (OpenSSL, BoringSSL, GnuTLS, Go)
  * dense high-volume runs per adapter
  * all adapters simultaneously on the host
  * four containerized library instances simultaneously

Raw output is one row per trial plus one row per observed event (latency) in
``raw/trials.csv`` and ``raw/event_latencies.csv``.
"""

import argparse
import json
import os
import random
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import benchlib as lib  # noqa: E402

BIN = lib.BIN
RAW = lib.RAW
HOST_LIBS = "/usr/lib/x86_64-linux-gnu"
BSSL_LIBS = "/tmp/opencode/contlibs"


def env_with(**values):
    env = os.environ.copy()
    env.update({key: str(value) for key, value in values.items()})
    return env


# ---------------------------------------------------------------------------
# Host workloads
# ---------------------------------------------------------------------------

WORKLOADS = {
    "openssl_ec": {
        "kind": "single",
        "library": "openssl",
        "enable": ["openssl"],
        "command": [
            str(BIN / "openssl-bench"),
            "--algo",
            "ec",
            "--iterations",
            "200",
            "--curve",
            "prime256v1",
        ],
        "expected_events": 600,
        "expected_actions": {"Context Created": 200, "Keygen Started": 200,
                             "Keygen Success": 200},
        "proc": "openssl-bench",
    },
    "openssl_rsa": {
        "kind": "single",
        "library": "openssl",
        "enable": ["openssl"],
        "command": [
            str(BIN / "openssl-bench"),
            "--algo",
            "rsa",
            "--iterations",
            "20",
            "--bits",
            "2048",
        ],
        "expected_events": 60,
        "expected_actions": {"Context Created": 20, "Keygen Started": 20,
                             "Keygen Success": 20},
        "proc": "openssl-bench",
    },
    "openssl_high": {
        "kind": "single",
        "library": "openssl",
        "enable": ["openssl"],
        "command": [
            str(BIN / "openssl-bench"),
            "--algo",
            "ec",
            "--iterations",
            "2000",
            "--curve",
            "prime256v1",
        ],
        "expected_events": 6000,
        "expected_actions": {"Context Created": 2000, "Keygen Started": 2000,
                             "Keygen Success": 2000},
        "proc": "openssl-bench",
    },
    "boringssl_full": {
        "kind": "single",
        "library": "boringssl",
        "enable": ["boringssl"],
        "command": [str(BIN / "bssl-bench"), "10"],
        "expected_events": 120,
        "expected_actions": {"Context Created": 40, "Keygen Started": 40,
                             "Keygen Success": 40},
        "proc": "bssl-bench",
    },
    "boringssl_high": {
        "kind": "single",
        "library": "boringssl",
        "enable": ["boringssl"],
        "command": [str(BIN / "bssl-bench"), "200", "--fast"],
        "expected_events": 1800,
        "expected_actions": {"Context Created": 600, "Keygen Started": 600,
                             "Keygen Success": 600},
        "proc": "bssl-bench",
    },
    "gnutls_full": {
        "kind": "single",
        "library": "gnutls",
        "enable": ["gnutls"],
        "command": [str(BIN / "gnutls-bench"), "10"],
        "expected_events": 120,
        "expected_actions": {"Context Created": 40, "Keygen Started": 40,
                             "Keygen Success": 40},
        "proc": "gnutls-bench",
    },
    "gnutls_high": {
        "kind": "single",
        "library": "gnutls",
        "enable": ["gnutls"],
        "command": [str(BIN / "gnutls-bench"), "200", "--fast"],
        "expected_events": 1800,
        "expected_actions": {"Context Created": 600, "Keygen Started": 600,
                             "Keygen Success": 600},
        "proc": "gnutls-bench",
    },
    "go_mixed": {
        "kind": "single",
        "library": "go",
        "enable": ["go"],
        "command": [str(BIN / "go-bench"), "10"],
        "expected_events": 51,
        "expected_actions": {"Keygen Started": 51},
        "proc": "go-bench",
        "env": {"QFENSE_SKIP_TLS": "1"},
        "attach_needles": [
            f"mapped={BIN / 'go-bench'}",
        ],
    },
    "go_high": {
        "kind": "single",
        "library": "go",
        "enable": ["go"],
        "command": [str(BIN / "go-bench"), "30"],
        "expected_events": 151,
        "expected_actions": {"Keygen Started": 151},
        "proc": "go-bench",
        "env": {"QFENSE_SKIP_TLS": "1"},
        "attach_needles": [
            f"mapped={BIN / 'go-bench'}",
        ],
    },
    "mixed_host": {
        "kind": "mixed",
        "library": "mixed",
        "enable": ["openssl", "boringssl", "gnutls"],
        "commands": [
            [
                str(BIN / "openssl-bench"),
                "--algo",
                "ec",
                "--iterations",
                "1000",
                "--curve",
                "prime256v1",
            ],
            [str(BIN / "bssl-bench"), "100", "--fast"],
            [str(BIN / "gnutls-bench"), "100", "--fast"],
        ],
        "expected_events": 4800,
        "expected_actions": {
            "Context Created": 1600,
            "Keygen Started": 1600,
            "Keygen Success": 1600,
        },
        "proc": None,
    },
    "container_go": {
        "kind": "go_container",
        "library": "go",
        "enable": ["go"],
        "expected_events": 101,
        "expected_actions": {"Keygen Started": 101},
        "proc": "go-bench",
    },
    "containers_multi": {
        "kind": "containers",
        "library": "mixed",
        "enable": ["openssl", "boringssl", "gnutls"],
        "expected_events": 4800,
        "expected_actions": {
            "Context Created": 1600,
            "Keygen Started": 1600,
            "Keygen Success": 1600,
        },
        "host_mount": "/tmp/opencode/p6b-hostlib",
        "host_lib": "/host/lib/libcrypto.so.3",
        "proc": None,
    },
}


# ---------------------------------------------------------------------------
# Container workload
# ---------------------------------------------------------------------------

CONTAINERS = {
    "openssl": {
        "mounts": [f"{HOST_LIBS}:/hostlibs:ro", f"{BIN}:/workload:ro"],
        "env": {"LD_LIBRARY_PATH": "/hostlibs"},
        "holder": ["/workload/hold", "/hostlibs/libcrypto.so.3", "7200"],
        "command": [
            "/workload/openssl-bench",
            "--algo",
            "ec",
            "--iterations",
            "1000",
            "--curve",
            "prime256v1",
        ],
        "keys": 1000,
        "impl": "openssl",
        "path": "/hostlibs/libcrypto.so.3",
    },
    "boringssl": {
        "mounts": [f"{BSSL_LIBS}:/libs:ro", f"{BIN}:/workload:ro"],
        "env": {"LD_LIBRARY_PATH": "/libs"},
        "holder": ["/workload/hold", "/libs/libcrypto.so", "7200"],
        "command": ["/workload/bssl-bench", "100", "--fast"],
        "keys": 300,
        "impl": "boringssl",
        "path": "/libs/libcrypto.so",
    },
    "gnutls": {
        "mounts": [f"{HOST_LIBS}:/hostlibs:ro", f"{BIN}:/workload:ro"],
        "env": {"LD_LIBRARY_PATH": "/hostlibs"},
        "holder": ["/workload/hold", "/hostlibs/libgnutls.so.30", "7200"],
        "command": ["/workload/gnutls-bench", "100", "--fast"],
        "keys": 300,
        "impl": "gnutls",
        "path": "/hostlibs/libgnutls.so.30",
    },
}


def container_name(key):
    return f"qfense-6b-c-{key}"


def clean_containers():
    for key in CONTAINERS:
        lib.docker("rm", "-f", container_name(key), timeout=30)


def start_container(key):
    spec = CONTAINERS[key]
    name = container_name(key)
    lib.docker("rm", "-f", name, timeout=30)
    command = [
        "docker",
        "run",
        "-d",
        "--name",
        name,
        "--network=host",
    ]
    for mount in spec["mounts"]:
        command.extend(["-v", mount])
    for env_key, env_value in spec.get("env", {}).items():
        command.extend(["-e", f"{env_key}={env_value}"])
    command.extend(["ubuntu:22.04", "sleep", "3600"])
    started = time.perf_counter_ns()
    lib.docker(*command[1:], timeout=30, check=True)
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        result = lib.docker(
            "inspect", "-f", "{{.State.Running}}", name, timeout=10
        )
        if (result.stdout or "").strip() == "true":
            break
        time.sleep(0.01)
    running_ns = time.perf_counter_ns()

    holder_ns = time.perf_counter_ns()
    if spec.get("holder"):
        holder_command = ["docker", "exec", "-d"]
        for env_key, env_value in spec.get("holder_env", {}).items():
            holder_command.extend(["-e", f"{env_key}={env_value}"])
        holder_command.extend([name, *spec["holder"]])
        lib.docker(*holder_command[1:], timeout=30, check=True)
        holder_ns = time.perf_counter_ns()
    return {
        "name": name,
        "start_ns": started,
        "running_ns": running_ns,
        "holder_ns": holder_ns,
        "startup_s": (running_ns - started) / 1e9,
        "holder_start_s": (holder_ns - started) / 1e9,
    }


def run_container_commands(commands, timeout=300):
    started = time.perf_counter_ns()
    procs = []
    for key, command in commands:
        name = container_name(key)
        procs.append(
            (
                key,
                subprocess.Popen(
                    ["docker", "exec", name, *command],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                ),
            )
        )
    results = {}
    for key, proc in procs:
        stdout, stderr = proc.communicate(timeout=timeout)
        if proc.returncode != 0:
            raise RuntimeError(
                f"container workload {key} failed: {stdout}\n{stderr}"
            )
        results[key] = lib.parse_last_json(stdout)
    finished = time.perf_counter_ns()
    return {
        "wall_ns": finished - started,
        "results": results,
        "cpu_user_s": sum(
            float(item.get("cpu_user_s") or 0) for item in results.values()
        ),
        "cpu_sys_s": sum(
            float(item.get("cpu_sys_s") or 0) for item in results.values()
        ),
        "maxrss_kb": max(
            (int(item.get("maxrss_kb") or 0) for item in results.values()),
            default=0,
        ),
    }


def stop_container(key):
    name = container_name(key)
    started = time.perf_counter_ns()
    lib.docker("stop", "-t", "1", name, timeout=20)
    stopped = time.perf_counter_ns()
    lib.docker("rm", "-f", name, timeout=20)
    return (stopped - started) / 1e9


def wait_container_attach(agent_logs, specs, timeout=20.0):
    """Wait for one container-local attach per adapter.

    The mapped path inside a container can resolve through a symlink (for
    example ``/lib/x86_64-linux-gnu`` instead of the bind-mount name), so the
    stable evidence is the adapter name plus ``host=0``.
    """
    wanted = {spec["impl"] for spec in specs.values()}
    deadline = time.monotonic() + timeout
    seen = {}
    text = ""
    while time.monotonic() < deadline:
        result = lib.agent_logs(agent_logs)
        text = result.stdout or ""
        for line in text.splitlines():
            if "[attach]" not in line or "host=0" not in line:
                continue
            for adapter in wanted:
                if f"adapter={adapter} " in line and adapter not in seen:
                    stamp = lib.log_line_timestamp(line)
                    if stamp:
                        seen[adapter] = stamp
        if len(seen) == len(wanted):
            return True, seen, text
        time.sleep(0.05)
    return False, seen, text


def container_cgroup_map(containers):
    """Map BPF cgroup ids to the container short id for this trial."""
    mapping = {}
    for key, info in containers.items():
        result = lib.docker(
            "inspect", "-f", "{{.State.Pid}}", info["name"], timeout=10
        )
        try:
            pid = int((result.stdout or "").strip())
        except ValueError:
            continue
        try:
            lines = Path(f"/proc/{pid}/cgroup").read_text().splitlines()
        except OSError:
            continue
        for line in lines:
            if not line.startswith("0::"):
                continue
            relative = line[3:].lstrip("/")
            root = f"/sys/fs/cgroup/{relative}"
            try:
                inode = os.stat(root).st_ino
            except OSError:
                continue
            mapping[inode] = info["short_id"]
            # ``docker exec`` can place a process in a nested cgroup below the
            # container scope. Walk the subtree so every exec process resolves
            # to the same container.
            for directory, _, _ in os.walk(root):
                try:
                    mapping[os.stat(directory).st_ino] = info["short_id"]
                except OSError:
                    continue
    return mapping


def run_containers(agent_name=None, wait_attach=True):
    started = {}
    for key in CONTAINERS:
        started[key] = start_container(key)
    attach_ok = True
    attach_stamps = {}
    if agent_name and wait_attach:
        attach_ok, attach_stamps, _ = wait_container_attach(
            agent_name, CONTAINERS
        )
        time.sleep(0.3)
    commands = [(key, spec["command"]) for key, spec in CONTAINERS.items()]
    containers = {}
    for key in CONTAINERS:
        inspected = lib.docker(
            "inspect", "-f", "{{.Id}}", container_name(key), timeout=10
        )
        containers[key] = {
            "name": container_name(key),
            "short_id": (inspected.stdout or "").strip()[:12],
        }
    cgroup_map = container_cgroup_map(containers)
    result = run_container_commands(commands)
    stopped = {key: stop_container(key) for key in CONTAINERS}
    result.update(
        {
            "startup_s": max(item["startup_s"] for item in started.values()),
            "startup_sum_s": sum(item["startup_s"] for item in started.values()),
            "holder_start_s": max(
                item["holder_start_s"] for item in started.values()
            ),
            "stop_s": max(stopped.values()),
            "stop_sum_s": sum(stopped.values()),
            "attach_ok": attach_ok,
            "attach_stamps": {key: value for key, value in attach_stamps.items()},
            "containers": containers,
            "cgroup_map": {str(key): value for key, value in cgroup_map.items()},
        }
    )
    return result


# ---------------------------------------------------------------------------
# Holders
# ---------------------------------------------------------------------------

HOLDERS = {
    "boringssl": {
        "command": [str(BIN / "hold"), f"{BSSL_LIBS}/libcrypto.so", "7200"],
        "env": {"LD_LIBRARY_PATH": BSSL_LIBS},
    },
    "gnutls": {
        "command": [str(BIN / "hold"), f"{HOST_LIBS}/libgnutls.so.30", "7200"],
        "env": None,
    },
    "go": {
        "command": [str(BIN / "go-bench"), "0"],
        "env": {"QFENSE_HOLD_MS": "7200000", "QFENSE_SKIP_TLS": "1"},
    },
}


def start_holders():
    procs = {}
    for key, spec in HOLDERS.items():
        env = os.environ.copy()
        env.update(spec.get("env") or {})
        procs[key] = subprocess.Popen(
            spec["command"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=env,
        )
    time.sleep(0.5)
    return procs


def stop_holders(procs):
    for proc in procs.values():
        if proc.poll() is None:
            proc.terminate()
    for proc in procs.values():
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


# ---------------------------------------------------------------------------
# Trial execution
# ---------------------------------------------------------------------------

def expected_actions(workload):
    return workload.get("expected_actions")


def go_container(agent_name=None):
    name = "qfense-6b-c-go"
    lib.docker("rm", "-f", name, timeout=30)
    base = [
        "docker",
        "run",
        "-d",
        "--name",
        name,
        "--network=host",
        "-e",
        "QFENSE_START_DELAY_MS=1500",
        "-e",
        "QFENSE_SKIP_TLS=1",
        "-v",
        f"{BIN}:/workload:ro",
        "ubuntu:22.04",
        "sleep",
        "3600",
    ]
    started = time.perf_counter_ns()
    lib.docker(*base[1:], timeout=30, check=True)
    holder = [
        "docker",
        "exec",
        "-d",
        "-e",
        "QFENSE_HOLD_MS=7200000",
        name,
        "/workload/go-bench",
        "0",
    ]
    lib.docker(*holder[1:], timeout=30, check=True)
    workload = [
        "docker",
        "exec",
        name,
        "/workload/go-bench",
        "20",
    ]
    startup_ns = None
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        result = lib.docker(
            "inspect", "-f", "{{.State.Running}}", name, timeout=10
        )
        if (result.stdout or "").strip() == "true":
            startup_ns = time.perf_counter_ns()
            break
        time.sleep(0.01)
    if agent_name:
        ok, _, _ = lib.wait_agent_needles(
            ["mapped=/workload/go-bench"], timeout=20
        )
        if not ok:
            print("    Go container attach wait failed", file=sys.stderr,
                  flush=True)
    work_started = time.perf_counter_ns()
    completed = subprocess.run(
        workload, capture_output=True, text=True, timeout=120
    )
    work_finished = time.perf_counter_ns()
    stop_started = time.perf_counter_ns()
    lib.docker("stop", "-t", "1", name, timeout=20)
    lib.docker("rm", "-f", name, timeout=20)
    stop_finished = time.perf_counter_ns()
    if completed.returncode != 0:
        raise RuntimeError(
            f"Go container failed: {completed.stdout}\n{completed.stderr}"
        )
    payload = lib.parse_last_json(completed.stdout)
    payload["wall_ns"] = work_finished - work_started
    payload["startup_s"] = (
        (startup_ns - started) / 1e9 if startup_ns else None
    )
    payload["stop_s"] = (stop_finished - stop_started) / 1e9
    return payload


def execute(workload, agent_name=None, wait_attach=True):
    kind = workload["kind"]
    if kind == "single":
        env = None
        if workload.get("env"):
            env = os.environ.copy()
            env.update(workload["env"])
        return lib.run_workload(workload["command"], env=env)
    if kind == "mixed":
        return lib.run_concurrent(workload["commands"])
    if kind == "containers":
        return run_containers(agent_name, wait_attach)
    if kind == "go_container":
        return go_container(agent_name)
    raise ValueError(kind)


def wait_agent_for_workload(workload, timeout=20.0):
    kind = workload["kind"]
    if kind in ("containers", "go_container"):
        return True, {}, ""
    needles = workload.get("attach_needles") or [
        f"[attach] adapter={name} " for name in workload["enable"]
    ]
    ok, stamps, text = lib.wait_agent_needles(needles, timeout=timeout)
    return ok, stamps, text


def summarise_events(events, expected):
    actions = lib.count_actions(events)
    latencies = [
        event["latency_ns"] / 1e6
        for event in events
        if event["latency_ns"] is not None
    ]
    return {
        "observed": len(events),
        "actions": actions,
        "latency_p50_ms": lib.percentile(latencies, 0.50),
        "latency_p95_ms": lib.percentile(latencies, 0.95),
        "latency_p99_ms": lib.percentile(latencies, 0.99),
        "latency_max_ms": max(latencies) if latencies else None,
        "negative_latencies": sum(1 for value in latencies if value < 0),
        "latency_count": len(latencies),
    }


def counter_summary(events):
    implementations = {}
    paths = {}
    containers = {}
    for event in events:
        impl = event.get("implementation") or "UNKNOWN"
        implementations[impl] = implementations.get(impl, 0) + 1
        path = event.get("library_path") or "UNKNOWN"
        paths[path] = paths.get(path, 0) + 1
        container = event.get("resolved_container") or event.get("container") or "UNKNOWN"
        containers[container] = containers.get(container, 0) + 1
    return implementations, paths, containers


def filter_for_workload(events, workload):
    filters = workload.get("path_filters") or {}
    if not filters:
        return events
    selected = []
    for event in events:
        impl = event.get("implementation")
        needle = filters.get(impl)
        if needle and needle not in (event.get("library_path") or ""):
            continue
        selected.append(event)
    return selected


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--trials", type=int, default=10)
    parser.add_argument("--warmups", type=int, default=1)
    parser.add_argument("--seed", type=int, default=20261130)
    parser.add_argument("--workloads", default=",".join(WORKLOADS))
    parser.add_argument("--out", default=str(RAW))
    parser.add_argument("--settle", type=float, default=0.5)
    args = parser.parse_args(argv)

    names = [item.strip() for item in args.workloads.split(",") if item.strip()]
    for name in names:
        if name not in WORKLOADS:
            raise SystemExit(f"unknown workload: {name}")

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    rng = random.Random(args.seed)
    lib.ensure_agent_gone()
    clean_containers()
    holders = {}
    trial_rows = []
    event_rows = []
    trial_order = 0
    metadata = {
        "started_at": lib.utc_now(),
        "seed": args.seed,
        "trials": args.trials,
        "warmups": args.warmups,
        "workloads": names,
        "image": lib.IMAGE,
        "git_commit": lib.git_commit(),
        "mode": "docker-direct",
        "config": {name: WORKLOADS[name] for name in names},
    }

    try:
        for name in names:
            workload = WORKLOADS[name]
            stop_holders(holders)
            holders = {}
            if workload["kind"] in ("single", "mixed") and any(
                adapter in ("boringssl", "gnutls")
                for adapter in workload["enable"]
            ) or (
                workload["kind"] == "single"
                and workload["enable"] == ["go"]
            ):
                # A long-lived host process keeps these host libraries mapped
                # before the agent scans, so a short workload cannot start
                # before attachment. Containers map their own libraries.
                holders = start_holders()
            print(f"[*] workload {name}", flush=True)
            for warm_mode in ("baseline", "agent"):
                if warm_mode == "baseline":
                    lib.ensure_agent_gone()
                    execute(workload)
                else:
                    start = lib.start_agent(
                        workload["enable"],
                        host_mount=workload.get("host_mount", True),
                        host_lib=workload.get("host_lib"),
                    )
                    if not start["ok"]:
                        raise RuntimeError(f"agent did not start: {start}")
                    ok, _, logs = wait_agent_for_workload(workload)
                    if not ok:
                        print(f"    warm-up attach wait failed for {name}",
                              file=sys.stderr, flush=True)
                    execute(workload, lib.AGENT_NAME, wait_attach=False)
                    lib.stop_agent()
                print(f"    warm-up {warm_mode} done", flush=True)

            for pair in range(1, args.trials + 1):
                order = ["baseline", "agent"]
                if rng.random() < 0.5:
                    order.reverse()
                for position, mode in enumerate(order, start=1):
                    trial_order += 1
                    start_info = None
                    if mode == "agent":
                        start_info = lib.start_agent(
                            workload["enable"],
                            host_mount=workload.get("host_mount", True),
                            host_lib=workload.get("host_lib"),
                        )
                        if not start_info["ok"]:
                            raise RuntimeError(
                                f"agent did not start: {start_info}"
                            )
                    else:
                        lib.ensure_agent_gone()
                    if args.settle:
                        time.sleep(args.settle)
                    if mode == "agent":
                        attached, _, _ = wait_agent_for_workload(workload)
                        if not attached:
                            print(
                                f"    attach wait failed for {name} "
                                f"pair {pair}",
                                file=sys.stderr,
                                flush=True,
                            )

                    probe_before = (
                        lib.agent_probe() if mode == "agent" else None
                    )
                    boot_before = lib.boot_wall_ns()
                    started = time.time_ns()
                    result = execute(
                        workload,
                        lib.AGENT_NAME if mode == "agent" else None,
                        wait_attach=(mode == "agent"),
                    )
                    finished = time.time_ns()
                    boot_after = lib.boot_wall_ns()
                    probe_after = (
                        lib.agent_probe() if mode == "agent" else None
                    )

                    agent_cpu_s = lib.agent_cpu_delta(probe_before, probe_after)
                    agent_rss_kb = (
                        probe_after.get("rss_kb") if probe_after else None
                    )

                    logs = ""
                    stats = {}
                    cleanup_s = None
                    if mode == "agent":
                        events = []
                        stop_info = lib.stop_agent()
                        logs = stop_info["logs"]
                        cleanup_s = stop_info["cleanup_s"]
                        stats = lib.parse_stats(logs)
                        events = lib.parse_events(
                            logs,
                            started,
                            finished,
                            (boot_before + boot_after) // 2,
                            implementations=set(workload["enable"]),
                            proc=workload.get("proc"),
                            path_substr=(
                                "go-bench"
                                if workload["library"] == "go"
                                else None
                            ),
                            keep_raw=(
                                name == "openssl_ec"
                                and pair == 1
                                and mode == "agent"
                            ),
                        )
                        events = filter_for_workload(events, workload)
                        if name == "openssl_ec" and pair == 1 and mode == "agent":
                            raw_path = out_dir / "real_events.ndjson"
                            with raw_path.open("w", encoding="utf-8") as handle:
                                for event in events:
                                    handle.write(
                                        json.dumps(
                                            event["raw_event"], sort_keys=True
                                        )
                                        + "\n"
                                    )
                        cgroup_map = result.get("cgroup_map") or {}
                        for event in events:
                            event["resolved_container"] = cgroup_map.get(
                                str(event.get("cgroup_id"))
                            )
                    else:
                        events = []

                    if workload["kind"] in ("containers", "go_container"):
                        elapsed_ns = result.get("wall_ns") or (
                            finished - started
                        )
                    else:
                        elapsed_ns = result.get("elapsed_ns") or (
                            finished - started
                        )
                    elapsed_s = elapsed_ns / 1e9
                    summary = summarise_events(events, workload)
                    impls, paths, containers = counter_summary(events)
                    expected = workload["expected_events"]
                    loss = (
                        max(expected - summary["observed"], 0)
                        if mode == "agent"
                        else None
                    )
                    expected_detail = expected_actions(workload) or {}
                    action_ok = all(
                        summary["actions"].get(action, 0) == count
                        for action, count in expected_detail.items()
                    ) and summary["observed"] == expected

                    row = {
                        "trial_order": trial_order,
                        "workload": name,
                        "library": workload["library"],
                        "mode": mode,
                        "pair": pair,
                        "position_in_pair": position,
                        "elapsed_s": round(elapsed_s, 9),
                        "wall_ns": elapsed_ns,
                        "cpu_user_s": round(
                            float(result.get("cpu_user_s") or 0.0), 6
                        ),
                        "cpu_sys_s": round(
                            float(result.get("cpu_sys_s") or 0.0), 6
                        ),
                        "maxrss_kb": result.get("maxrss_kb"),
                        "agent_cpu_s": round(agent_cpu_s, 6)
                        if agent_cpu_s is not None
                        else None,
                        "agent_rss_kb": agent_rss_kb,
                        "agent_start_s": round(start_info["setup_s"], 6)
                        if start_info and start_info.get("setup_s")
                        else None,
                        "cleanup_s": round(cleanup_s, 6)
                        if cleanup_s is not None
                        else None,
                        "expected_events": expected,
                        "observed_events": summary["observed"],
                        "event_loss": loss,
                        "event_loss_rate": round(loss / expected, 6)
                        if loss is not None and expected
                        else None,
                        "event_throughput_per_s": round(
                            summary["observed"] / elapsed_s, 3
                        )
                        if mode == "agent" and elapsed_s
                        else None,
                        "context_events": summary["actions"].get(
                            "Context Created", 0
                        ),
                        "started_events": summary["actions"].get(
                            "Keygen Started", 0
                        ),
                        "success_events": summary["actions"].get(
                            "Keygen Success", 0
                        ),
                        "failed_events": summary["actions"].get(
                            "Keygen Failed", 0
                        ),
                        "action_counts_match": action_ok,
                        "latency_p50_ms": round(summary["latency_p50_ms"], 4)
                        if summary["latency_p50_ms"] is not None
                        else None,
                        "latency_p95_ms": round(summary["latency_p95_ms"], 4)
                        if summary["latency_p95_ms"] is not None
                        else None,
                        "latency_p99_ms": round(summary["latency_p99_ms"], 4)
                        if summary["latency_p99_ms"] is not None
                        else None,
                        "latency_max_ms": round(summary["latency_max_ms"], 4)
                        if summary["latency_max_ms"] is not None
                        else None,
                        "latency_samples": summary["latency_count"],
                        "negative_latencies": summary["negative_latencies"],
                        "ringbuf_drops": stats.get("ringbuf_drops"),
                        "kernel_emitted": sum(
                            value
                            for key, value in stats.items()
                            if key.startswith("events_")
                            and isinstance(value, int)
                        )
                        if stats
                        else None,
                        "stats": json.dumps(stats, sort_keys=True) if stats else "",
                        "implementations": json.dumps(impls, sort_keys=True),
                        "library_paths": json.dumps(paths, sort_keys=True),
                        "containers": json.dumps(containers, sort_keys=True),
                        "cgroup_map": json.dumps(
                            {
                                str(key): value
                                for key, value in (
                                    result.get("cgroup_map") or {}
                                ).items()
                            },
                            sort_keys=True,
                        )
                        if workload["kind"] == "containers"
                        else "",
                        "container_startup_s": round(
                            result.get("startup_s"), 6
                        )
                        if workload["kind"] in ("containers", "go_container")
                        and result.get("startup_s") is not None
                        else None,
                        "container_stop_s": round(result.get("stop_s"), 6)
                        if workload["kind"] == "containers"
                        else None,
                        "container_attach_ok": result.get("attach_ok")
                        if workload["kind"] == "containers"
                        else None,
                        "started_at": lib.utc_now(),
                    }
                    trial_rows.append(row)

                    for event in events:
                        event_rows.append(
                            {
                                "trial_order": trial_order,
                                "event_id": event.get("event_id"),
                                "workload": name,
                                "library": workload["library"],
                                "mode": mode,
                                "implementation": event["implementation"],
                                "probe": event["probe"],
                                "action": event["action"],
                                "algo": event["algo"],
                                "proc": event["proc"],
                                "pid": event["pid"],
                                "library_path": event["library_path"],
                                "container": event.get("resolved_container")
                                or event["container"],
                                "cgroup_id": event.get("cgroup_id"),
                                "latency_ms": (
                                    round(event["latency_ns"] / 1e6, 6)
                                    if event["latency_ns"] is not None
                                    else None
                                ),
                            }
                        )
                    print(
                        f"    {trial_order:3d} {name:16s} {mode:8s} "
                        f"elapsed={elapsed_s:8.4f}s events={summary['observed']}"
                        f"/{expected} drop={stats.get('ringbuf_drops')}",
                        flush=True,
                    )
    finally:
        lib.ensure_agent_gone()
        clean_containers()
        stop_holders(holders)

    lib.write_csv(out_dir / "trials.csv", trial_rows)
    lib.write_csv(out_dir / "event_latencies.csv", event_rows)
    metadata["finished_at"] = lib.utc_now()
    metadata["trials_recorded"] = len(trial_rows)
    lib.write_json(out_dir / "run.json", metadata)
    print(f"[*] wrote {len(trial_rows)} trials and {len(event_rows)} events",
          flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
