#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="${OPENPQC_VERSION:-1.0.0}"
STAGE="${ROOT}/airgap-bundle"
ZIP="${ROOT}/openpqc-airgap-bundle-v${VERSION}.zip"

rm -rf "$STAGE" "$ZIP"
mkdir -p "$STAGE"

cp -R "${ROOT}/bin" "${STAGE}/bin"
cp -R "${ROOT}/spec" "${STAGE}/spec"
cp -R "${ROOT}/policies" "${STAGE}/policies"
cp -R "${ROOT}/integrations" "${STAGE}/integrations"
cp "${ROOT}/LICENSE" "${STAGE}/LICENSE"
cp "${ROOT}/SECURITY.md" "${STAGE}/SECURITY.md"

(
  cd "$STAGE"
  if command -v sha256sum >/dev/null 2>&1; then
    find bin spec policies integrations LICENSE SECURITY.md -type f | LC_ALL=C sort | xargs sha256sum > SHA256SUMS
  else
    find bin spec policies integrations LICENSE SECURITY.md -type f | LC_ALL=C sort | xargs shasum -a 256 > SHA256SUMS
  fi
  if command -v zip >/dev/null 2>&1; then
    zip -q -r "$ZIP" bin spec policies integrations LICENSE SECURITY.md SHA256SUMS
  else
    python3 -c "import os, zipfile; z=zipfile.ZipFile('${ZIP}','w',zipfile.ZIP_DEFLATED); [z.write(os.path.join(r,f), os.path.relpath(os.path.join(r,f), '.')) for r,_,fs in os.walk('.') for f in sorted(fs)]"
  fi
)

rm -rf "$STAGE"
echo "Air-gap bundle created: ${ZIP}"
