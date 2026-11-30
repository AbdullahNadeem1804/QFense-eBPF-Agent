#!/usr/bin/env bash
# Build the Phase 7 candidate image without touching the stable tag.
set -euo pipefail

cd "$(dirname "$0")/../.."
IMAGE="${IMAGE:-qfense-core:phase7-candidate}"

echo "[*] building loader"
make -C core-agent loader

echo "[*] building $IMAGE"
docker build -t "$IMAGE" core-agent

echo "[*] image digest"
docker inspect --format '{{index .RepoDigests 0}}' "$IMAGE" 2>/dev/null || \
    docker inspect --format '{{.Id}}' "$IMAGE"

echo "[*] verifying adapters inside the image"
docker run --rm --entrypoint /app/loader "$IMAGE" --list-adapters
