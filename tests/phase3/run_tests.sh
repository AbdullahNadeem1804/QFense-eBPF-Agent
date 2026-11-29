#!/usr/bin/env bash
# Phase 3 regression suite: static CBOM parsing, runtime parsing, correlation
# semantics, output contracts and the controlled evaluation harness.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO"

python3 -m unittest discover -s tests/phase3 -p 'test_*.py' -v
python3 tests/phase3/evaluate.py --repetitions 5
