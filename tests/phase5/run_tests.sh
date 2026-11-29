#!/usr/bin/env bash
# Phase 5 regression suite: evidence normalization, algorithm classification,
# versioned rules, confidence methodology, assessments and the additive
# control-plane integration. Prior phases are run first.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO"

for phase in 0 1 2 3; do
    python3 -m unittest discover -s "tests/phase${phase}" -p 'test_*.py' -q
done
python3 -m unittest discover -s tests/phase5 -p 'test_*.py' -v
