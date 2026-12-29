#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

mkdir -p bin
EXT="$(go env GOEXE)"
CMDS=(openpqc pqcscan pqcprobe pqcpolicy pqcgate pqcevidence pqcverify pqcconform pqcbench sample-adapter)

for c in "${CMDS[@]}"; do
  echo "Building bin/${c}${EXT} ..."
  CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "bin/${c}${EXT}" "./cmd/${c}"
done

echo "All ${#CMDS[@]} OpenPQC binaries built successfully in bin/"
