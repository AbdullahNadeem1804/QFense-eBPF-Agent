#!/usr/bin/env bash
# Phase 4 regression suite: schema v1.2, persistence, adapter identity and the
# complete prior regression set (Phases 0, 1, 2, 3 and 5).
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO"

make -C core-agent loader

for phase in 0 1 2 3 5; do
    python3 -m unittest discover -s "tests/phase${phase}" -p 'test_*.py' -q
done
python3 -m unittest discover -s tests/phase4 -p 'test_*.py' -v
