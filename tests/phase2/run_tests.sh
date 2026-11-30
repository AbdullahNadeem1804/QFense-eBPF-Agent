#!/usr/bin/env bash
# Phase 2 regression suite: schema/persistence/bridge tests plus the loader
# identity harness. Requires the core-agent BPF skeleton to have been built.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO"

if [ ! -f core-agent/probe.skel.h ]; then
    make -C core-agent loader
fi

python3 -m unittest discover -s tests/phase0 -p 'test_*.py' -q
python3 -m unittest discover -s tests/phase1 -p 'test_*.py' -q
python3 -m unittest discover -s tests/phase2 -p 'test_*.py' -q

OUT="$(mktemp -d /tmp/qfense-phase2-identity-XXXXXX)"
trap 'rm -rf "$OUT"' EXIT
gcc -g -O2 -I core-agent -o "$OUT/identity_harness" \
    tests/phase2/identity_harness.c core-agent/adapters/*.c -lbpf -lelf -lz
"$OUT/identity_harness"
