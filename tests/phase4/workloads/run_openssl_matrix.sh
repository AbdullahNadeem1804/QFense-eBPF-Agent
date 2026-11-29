#!/usr/bin/env bash
# Run the OpenSSL stability matrix against a directory of libcrypto builds.
#
#   run_openssl_matrix.sh /path/to/matrix [rounds]
#
# The matrix directory contains one subdirectory per version, each with a
# libcrypto.so.3. The script runs the agent explicitly against that library,
# executes the real key-generation workload, and requires all four algorithms
# to produce a complete lifecycle with zero ring-buffer drops.
#
# Requires: docker, gcc, a built core-agent/loader, and a qfense-core image.
set -euo pipefail

MATRIX="${1:?usage: run_openssl_matrix.sh MATRIX_DIR [ROUNDS]}"
ROUNDS="${2:-3}"
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
IMAGE="${QFENSE_AGENT_IMAGE:-qfense-core:v1}"
WORKLOAD="${TMPDIR:-/tmp}/qfense-openssl3-workload"

if [ ! -x "$WORKLOAD" ]; then
    INC="${OPENSSL_INCLUDE:-/usr/include}"
    gcc -O1 -I"$INC" -I"$INC/x86_64-linux-gnu" \
        "$REPO/tests/phase4/workloads/openssl3_workload.c" \
        -o "$WORKLOAD" -L/lib/x86_64-linux-gnu -l:libcrypto.so.3
fi

make -C "$REPO/core-agent" loader >/dev/null

fail=0
for dir in "$MATRIX"/*/; do
    version="$(basename "$dir")"
    lib="/matrix/$version/libcrypto.so.3"
    if [ ! -f "$dir/libcrypto.so.3" ]; then
        echo "$version: SKIP (no libcrypto.so.3)"
        continue
    fi

    name="qfense-matrix-$$"
    docker rm -f "$name" >/dev/null 2>&1 || true
    docker run -d --name "$name" --privileged --pid=host --network=host \
        -v /sys/kernel/tracing:/sys/kernel/tracing \
        -v /lib:/host/lib:ro \
        -v "$MATRIX:/matrix:ro" \
        -v "$REPO/core-agent/loader:/app/loader:ro" \
        "$IMAGE" ./loader --host-lib "$lib" --no-container-local >/dev/null
    sleep 2

    LD_LIBRARY_PATH="$dir" "$WORKLOAD" "$ROUNDS" >/dev/null

    sleep 1
    docker stop -t 5 "$name" >/dev/null
    docker logs "$name" > "${TMPDIR:-/tmp}/qfense-matrix-$version.log" \
        2> "${TMPDIR:-/tmp}/qfense-matrix-$version.err"
    docker rm "$name" >/dev/null

    if python3 - "$version" "${TMPDIR:-/tmp}/qfense-matrix-$version.log" \
        "${TMPDIR:-/tmp}/qfense-matrix-$version.err" "$ROUNDS" <<'PY'
import collections
import json
import re
import sys

version, log, err, rounds = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
counts = collections.Counter()
received = 0
with open(log, encoding="utf-8") as handle:
    for line in handle:
        line = line.strip()
        if not line.startswith("{"):
            continue
        event = json.loads(line)
        received += 1
        counts[(event["action"], event["algo"])] += 1

expected = rounds * 3
ok = received == expected * 4
for algo in ("RSA", "EC", "X25519", "ED25519"):
    for action in ("Context Created", "Keygen Started", "Keygen Success"):
        ok = ok and counts[(action, algo)] == rounds

drops = None
with open(err, encoding="utf-8") as handle:
    for line in handle:
        match = re.search(r"ringbuf_drops=(\d+)", line)
        if match:
            drops = int(match.group(1))
ok = ok and drops == 0
print(f"{version}: events={received} expected={expected * 4} drops={drops} "
      f"{'PASS' if ok else 'FAIL'}")
sys.exit(0 if ok else 1)
PY
    then
        :
    else
        fail=1
    fi
done

exit "$fail"
