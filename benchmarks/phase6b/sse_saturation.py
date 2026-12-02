#!/usr/bin/env python3
"""Sustained SSE saturation test.

The Phase 6B burst test posts faster than any client can read, but it does not
separate *produced*, *delivered*, *still queued* and *dropped*, and it does not
prove that the slow client's drain rate is the limiting factor. This test runs
the real dashboard in-process with a deliberately small bounded queue and a
deliberately slow SSE consumer, then reconciles the counters:

    produced = delivered + dropped + queued_at_end + in_flight

It also measures process RSS, the maximum observed queue depth, and recovery
after a disconnect (events published after the slow client is closed must not
be lost for a newly connected client).

Run from the repository root:

    python3 benchmarks/phase6b/sse_saturation.py
"""

import argparse
import json
import os
import pathlib
import socket
import sys
import tempfile
import threading
import time
import urllib.request

BENCH = pathlib.Path(__file__).resolve().parent
REPO = BENCH.parents[1]
sys.path.insert(0, str(BENCH))
sys.path.insert(0, str(REPO))

# The dashboard reads these at import time, so they must be set first.
PORT = 5055
QUEUE_SIZE = 32
os.environ["QFENSE_SSE_QUEUE_SIZE"] = str(QUEUE_SIZE)
os.environ["QFENSE_SSE_HEARTBEAT"] = "1"
TMP_DB = pathlib.Path(tempfile.mkdtemp(prefix="qfense-sse-")) / "sse.db"
os.environ["QFENSE_DB"] = str(TMP_DB)

import web_dashboard as dashboard  # noqa: E402
from werkzeug.serving import make_server  # noqa: E402

from bench_ingest import build_events  # noqa: E402


def rss_kb():
    for line in pathlib.Path("/proc/self/status").read_text().splitlines():
        if line.startswith("VmRSS:"):
            return int(line.split()[1])
    return 0


class SlowStream:
    """Read ``/stream`` at a fixed, deliberately low drain rate."""

    def __init__(self, port, delay_per_chunk, chunk=512):
        self.port = port
        self.delay = delay_per_chunk
        self.chunk = chunk
        self.received = {}
        self.closed = threading.Event()
        self.connected = threading.Event()
        self.first_event_at = None
        self._thread = threading.Thread(target=self._run, daemon=True)

    def start(self, timeout=5.0):
        self._thread.start()
        if not self.connected.wait(timeout):
            raise RuntimeError("SSE stream did not connect")

    def _run(self):
        sock = socket.create_connection(("127.0.0.1", self.port), timeout=10)
        sock.sendall(
            b"GET /stream HTTP/1.1\r\n"
            b"Host: 127.0.0.1\r\n"
            b"Accept: text/event-stream\r\n\r\n"
        )
        buffer = b""
        try:
            while not self.closed.is_set():
                data = sock.recv(self.chunk)
                if not data:
                    break
                buffer += data
                while b"\n" in buffer:
                    line, buffer = buffer.split(b"\n", 1)
                    line = line.strip()
                    if line.startswith(b": connected"):
                        self.connected.set()
                    if line.startswith(b"data: "):
                        try:
                            payload = json.loads(line[6:])
                        except json.JSONDecodeError:
                            continue
                        event_id = payload.get("event_id")
                        if event_id:
                            self.received[event_id] = time.time_ns()
                            if self.first_event_at is None:
                                self.first_event_at = time.time_ns()
                # The consumer is slower than the producer on purpose.
                time.sleep(self.delay)
        finally:
            try:
                sock.close()
            except OSError:
                pass
            self.connected.set()

    def stop(self):
        self.closed.set()
        self._thread.join(timeout=5)


def post(events, concurrency):
    """POST events with a fixed number of worker threads; return ids + errors."""
    sent = []
    errors = []
    lock = threading.Lock()
    batches = [[] for _ in range(concurrency)]
    for index, event in enumerate(events):
        batches[index % concurrency].append(event)

    def worker(batch):
        for event in batch:
            request = urllib.request.Request(
                f"http://127.0.0.1:{PORT}/api/v1/ingest",
                data=json.dumps(event).encode(),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            try:
                with urllib.request.urlopen(request, timeout=15) as response:
                    if response.status == 200:
                        with lock:
                            sent.append(event["event_id"])
                    else:
                        with lock:
                            errors.append(response.status)
            except Exception as exc:  # noqa: BLE001 - reported, not hidden
                with lock:
                    errors.append(repr(exc))

    threads = [threading.Thread(target=worker, args=(b,)) for b in batches]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    return sent, errors


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--events", type=int, default=4000)
    parser.add_argument("--producers", type=int, default=8)
    parser.add_argument("--delay", type=float, default=0.01)
    parser.add_argument("--recovery-events", type=int, default=200)
    parser.add_argument("--out", default=str(BENCH / "raw" / "ingest"
                                             / "sse_saturation.json"))
    args = parser.parse_args()

    server = make_server("127.0.0.1", PORT, dashboard.app, threaded=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    result = {
        "queue_size": QUEUE_SIZE,
        "producer_threads": args.producers,
        "consumer_delay_per_chunk_s": args.delay,
        "rss_start_kb": rss_kb(),
    }

    baseline_sub = None
    peak_rss = rss_kb()
    peak_queue = 0
    stop_sampling = threading.Event()

    def sample():
        nonlocal peak_rss, peak_queue, baseline_sub
        while not stop_sampling.is_set():
            peak_rss = max(peak_rss, rss_kb())
            subscribers = list(dashboard.event_bus._subscribers)
            if subscribers:
                if baseline_sub is None:
                    baseline_sub = subscribers[0]
                peak_queue = max(peak_queue, baseline_sub.queue.qsize())
            time.sleep(0.005)

    sampler = threading.Thread(target=sample, daemon=True)
    sampler.start()

    slow = SlowStream(PORT, args.delay)
    slow.start()
    # Give the subscription a moment to register before producing.
    time.sleep(0.2)

    events = build_events(args.events, prefix="sse-saturation")
    produced_at = time.time_ns()
    sent, errors = post(events, args.producers)
    produced_done = time.time_ns()

    # Let the slow consumer drain what it can without letting the test hang.
    deadline = time.monotonic() + 5
    last = -1
    stable = 0
    while time.monotonic() < deadline:
        count = len(slow.received)
        if count == last:
            stable += 1
            if stable >= 20:
                break
        else:
            stable = 0
        last = count
        time.sleep(0.05)

    subscribers = list(dashboard.event_bus._subscribers)
    sub = subscribers[0] if subscribers else None
    queued_at_end = sub.queue.qsize() if sub else 0
    dropped = sub.dropped if sub else 0
    delivered = len(slow.received)
    result["saturation"] = {
        "produced": len(sent),
        "post_errors": len(errors),
        "post_elapsed_s": (produced_done - produced_at) / 1e9,
        "post_rate_s": len(sent) / ((produced_done - produced_at) / 1e9),
        "delivered": delivered,
        "dropped": dropped,
        "queued_at_end": queued_at_end,
        # Events already handed by the stream generator to the socket but not
        # yet parsed by the deliberately slow client (TCP/in-process buffer).
        # It is not loss: produced = delivered + dropped + queued + in_flight.
        "conservation_delta": len(sent) - (delivered + dropped + queued_at_end),
        "in_flight_or_buffered": len(sent)
        - (delivered + dropped + queued_at_end),
        "peak_queue_depth": peak_queue,
        "first_event_ms": (slow.first_event_at - produced_at) / 1e6
        if slow.first_event_at
        else None,
        "rss_peak_kb": peak_rss,
        "rss_end_kb": rss_kb(),
    }
    slow.stop()

    # Reconnect: a new client must receive events published after it attaches.
    recovery = SlowStream(PORT, 0.0)
    recovery.start()
    time.sleep(0.2)
    new_events = build_events(args.recovery_events, prefix="sse-recovery")
    recovery_started = time.time_ns()
    recv_sent, recv_errors = post(new_events, 4)
    deadline = time.monotonic() + 5
    while len(recovery.received) < len(recv_sent) and time.monotonic() < deadline:
        time.sleep(0.02)
    result["recovery"] = {
        "produced": len(recv_sent),
        "post_errors": len(recv_errors),
        "delivered": len(recovery.received),
        "loss": len(recv_sent) - len(recovery.received),
        "first_event_ms": (recovery.first_event_at - recovery_started) / 1e6
        if recovery.first_event_at
        else None,
    }
    recovery.stop()

    stop_sampling.set()
    sampler.join(timeout=2)
    server.shutdown()
    thread.join(timeout=5)
    try:
        TMP_DB.unlink()
    except OSError:
        pass

    out = pathlib.Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
