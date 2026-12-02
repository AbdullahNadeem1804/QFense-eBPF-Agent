#!/usr/bin/env bash
# Phase 7 security regression suite.
set -euo pipefail
cd "$(dirname "$0")/../.."
exec python3 -m unittest discover -s tests/phase7 -p 'test_*.py' "$@"
