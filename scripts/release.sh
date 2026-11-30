#!/usr/bin/env bash
# Create the QFense release source archive, checksums and manifest outside the
# repository.  Nothing is pushed or published.
#
# Usage: bash scripts/release.sh v1.0.0-rc1
set -euo pipefail

TAG="${1:-v1.0.0-rc1}"
VERSION="${TAG#v}"
ROOT="$(git rev-parse --show-toplevel)"
OUT="${QFENSE_RELEASE_DIR:-$HOME/qfense-release}"
ARCHIVE="qfense-${VERSION}.tar.gz"
PREFIX="qfense-${VERSION}/"

cd "$ROOT"

if ! git rev-parse --verify --quiet "refs/tags/$TAG" >/dev/null; then
  echo "error: tag $TAG does not exist" >&2
  exit 1
fi

if [ -n "$(git status --porcelain)" ]; then
  echo "error: working tree is not clean; commit or stash first" >&2
  git status --short >&2
  exit 1
fi

mkdir -p "$OUT"
rm -f "$OUT/$ARCHIVE" "$OUT/SHA256SUMS"

git archive --format=tar.gz --prefix="$PREFIX" "$TAG" > "$OUT/$ARCHIVE"

if [ -f release/RELEASE-MANIFEST.json ]; then
  cp release/RELEASE-MANIFEST.json "$OUT/RELEASE-MANIFEST.json"
fi

(
  cd "$OUT"
  sha256sum "$ARCHIVE" > SHA256SUMS
  if [ -f RELEASE-MANIFEST.json ]; then
    sha256sum RELEASE-MANIFEST.json >> SHA256SUMS
  fi
)

echo "release artifacts in $OUT"
cat "$OUT/SHA256SUMS"
