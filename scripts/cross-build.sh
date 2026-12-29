#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="${OPENPQC_VERSION:-1.1.0}"
OUT_BASE="${ROOT}/releases"
cd "$ROOT"

TARGETS=(
  "linux amd64 "
  "linux arm64 "
  "darwin amd64 "
  "darwin arm64 "
  "windows amd64 .exe"
)

for entry in "${TARGETS[@]}"; do
  read -r OS ARCH EXT <<< "$entry"
  DIR="${OUT_BASE}/openpqc-${VERSION}-${OS}-${ARCH}"
  mkdir -p "$DIR"
  for c in openpqc pqcverify; do
    echo "Cross-building ${c} (${OS}/${ARCH})..."
    GOOS="$OS" GOARCH="$ARCH" CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "${DIR}/${c}${EXT}" "./cmd/${c}"
  done
  cp LICENSE SECURITY.md README.md "$DIR/"
done

echo "Cross-platform release binaries built in: ${OUT_BASE}"
