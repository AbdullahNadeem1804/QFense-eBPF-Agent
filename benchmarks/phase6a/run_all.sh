#!/usr/bin/env bash
# Reproduce the Phase 6A baseline measurements end to end.
#
# Requirements on the benchmark VM: gcc, Docker, kubectl, K3s, OpenSSL 3.x,
# Python 3 with requests/jsonschema/flask, and a working kubeconfig.
#
# The script builds the workload and the benchmark agent image, imports both
# into the K3s containerd store, then runs the paired trials and analysis.
set -euo pipefail

cd "$(dirname "$0")"
export KUBECONFIG="${KUBECONFIG:-/home/abdullah/.kube/config}"

TRIALS="${TRIALS:-10}"
WARMUPS="${WARMUPS:-1}"
BRIDGE_TRIALS="${BRIDGE_TRIALS:-10}"
BRIDGE_EVENTS="${BRIDGE_EVENTS:-2000}"
BRIDGE_POSTS="${BRIDGE_POSTS:-300}"

echo "[1/6] building workload and agent"
gcc -O2 -Wall -o bench-workload bench_workload.c \
    /lib/x86_64-linux-gnu/libcrypto.so.3
make -C ../../core-agent loader

echo "[2/6] building benchmark images"
docker build -f container/Dockerfile -t qfense-bench:v1 .
docker build -f container/Dockerfile.agent -t qfense-bench-agent:v1 ../..

import_image() {
    local image="$1"
    docker save "$image" | docker run --rm -i --privileged \
        -v /run/k3s/containerd/containerd.sock:/run/k3s/containerd/containerd.sock \
        -v /usr/local/bin/k3s:/k3s:ro \
        ubuntu:22.04 \
        /k3s ctr -a /run/k3s/containerd/containerd.sock -n k8s.io images import -
}

echo "[3/6] importing images into K3s"
import_image qfense-bench:v1
import_image qfense-bench-agent:v1

echo "[4/6] capturing environment"
python3 collect_env.py

echo "[5/6] paired workload trials (${TRIALS} pairs, ${WARMUPS} warm-up)"
python3 run_bench.py --trials "$TRIALS" --warmups "$WARMUPS"

echo "[6/6] bridge/DB ingestion and analysis"
python3 bench_bridge.py \
    --trials "$BRIDGE_TRIALS" \
    --events "$BRIDGE_EVENTS" \
    --posts "$BRIDGE_POSTS"
python3 analyze.py

echo "done: raw data in $(pwd)/raw, summary in $(pwd)/raw/summary.md"
