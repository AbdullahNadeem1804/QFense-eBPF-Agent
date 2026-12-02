#!/usr/bin/env bash
#
# Rebuild the Phase 6B workloads and run every measurement stage.
#
# The harness uses Docker directly (privileged, --pid=host) because Phase 6B
# evaluates the Phase 4 instrumentation path. K3s remains available but its
# DaemonSet is not toggled here.
set -euo pipefail

cd "$(dirname "$0")"

TRIALS="${TRIALS:-10}"
INGEST_TRIALS="${INGEST_TRIALS:-10}"
HIGH_TRIALS="${HIGH_TRIALS:-5}"
CORR_TRIALS="${CORR_TRIALS:-10}"
FRESH="${FRESH:-1}"

if [[ "$FRESH" == "1" ]]; then
  rm -rf raw
fi
mkdir -p raw bin

BSSL_INCLUDE=/tmp/opencode/tools/sysroot/usr/include
BSSL_LIBS=/tmp/opencode/contlibs
GO_BIN=/tmp/opencode/tools/go/bin

echo "[*] building workloads"
gcc -O2 -Wall workloads/hold.c -o bin/hold -ldl
gcc -O2 -Wall -I"$BSSL_INCLUDE" -I"$BSSL_INCLUDE/x86_64-linux-gnu" \
  workloads/bssl_bench.c -o bin/bssl-bench \
  -L"$BSSL_LIBS" -l:libcrypto.so -Wl,-rpath,"$BSSL_LIBS"
gcc -O2 -Wall -I"$BSSL_INCLUDE" -I"$BSSL_INCLUDE/x86_64-linux-gnu" \
  workloads/gnutls_bench.c -o bin/gnutls-bench \
  /lib/x86_64-linux-gnu/libgnutls.so.30
gcc -O2 -Wall workloads/openssl_bench.c -o bin/openssl-bench \
  -L/lib/x86_64-linux-gnu -l:libcrypto.so.3
(
  cd workloads/go
  PATH="$GO_BIN:$PATH" HOME="$HOME" CGO_ENABLED=0 \
    go build -o ../../bin/go-bench .
)

echo "[*] environment"
python3 collect_env.py

echo "[*] workload trials"
python3 run_bench.py --trials "$TRIALS" --out raw

echo "[*] bridge/dashboard/SSE"
python3 bench_ingest.py --replay-trials "$INGEST_TRIALS" \
  --high-trials "$HIGH_TRIALS" --out raw/ingest

echo "[*] correlation"
python3 bench_correlation.py --trials "$CORR_TRIALS" \
  --real-trials "$CORR_TRIALS" --out raw/correlation

echo "[*] analysis"
python3 analyze.py

echo "[*] done"
