#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="${ROOT}/demo-output"
mkdir -p "${OUT}/policies"

BIN="${ROOT}/bin/openpqc"
VERIFY="${ROOT}/bin/pqcverify"
ADAPTER="${ROOT}/bin/sample-adapter"
CORPUS="${ROOT}/examples/demo-corpus"
CORPUS100="${ROOT}/examples/migbench-100"
CORPUS_REAL="${ROOT}/examples/realworld-bench"

echo "=== 1. Generate offline Ed25519 signing key & trust root ==="
"$BIN" keygen --out-dir "${OUT}/keys" --name "demo"

echo "=== 2. Scan multi-language corpus + external KMS adapter -> CycloneDX 1.6 CBOM ==="
"$BIN" scan --target "$CORPUS" --adapters "$ADAPTER" --out "${OUT}/cbom.json"

echo "=== 3. Evaluate NIST IR 8547 policy + waivers + SARIF 2.1.0 ==="
"$BIN" policy --cbom "${OUT}/cbom.json" --profile nist-ir-8547 --waivers "${CORPUS}/waivers.json" --criticality high --exposure internet --data-sensitivity regulated --out "${OUT}/policy.json" --sarif "${OUT}/openpqc.sarif"
cp "${OUT}/policy.json" "${OUT}/policies/demo-corpus-policy.json"

echo "=== 4. Enforce fail-closed CI gate & emit approval-gated PR plan ==="
set +e
"$BIN" gate --policy "${OUT}/policy.json" --pr-plan "${OUT}/migration-pr.md"
GATE_RC=$?
set -e
echo "(Expected gate exit code 2 on demo corpus containing MD5/SHA-1/RSA-1024; actual=${GATE_RC})"
if [ "$GATE_RC" -ne 2 ]; then
  echo "ERROR: expected fail-closed exit code 2, got ${GATE_RC}" >&2
  exit 1
fi

echo "=== 5. Sign DSSE v1 / in-toto v1 attestation + transparency log ==="
"$BIN" evidence --artifact demo-corpus --cbom "${OUT}/cbom.json" --policy "${OUT}/policy.json" --key "${OUT}/keys/demo.private.json" --approvals "sec-lead@example.org" --tlog "${OUT}/tlog.jsonl" --out "${OUT}/evidence.dsse.json"

echo "=== 6. Independently verify offline with standalone pqcverify ==="
"$VERIFY" --envelope "${OUT}/evidence.dsse.json" --trust-root "${OUT}/keys" --cbom "${OUT}/cbom.json" --policy "${OUT}/policy.json" --tlog "${OUT}/tlog.jsonl"

echo "=== 7. Export auditor HTML report & Mermaid evidence graph ==="
"$BIN" audit-report --envelope "${OUT}/evidence.dsse.json" --trust-root "${OUT}/keys/demo.trustroot.json" --cbom "${OUT}/cbom.json" --policy "${OUT}/policy.json" --tlog "${OUT}/tlog.jsonl" --html "${OUT}/audit-report.html" --mermaid "${OUT}/evidence-graph.mmd"

echo "=== 8. Run 21-test PQC Conformance & Interop Lab (+ HTML matrix) ==="
"$BIN" conform --out "${OUT}/conformance.json" --html "${OUT}/conformance.html"

echo "=== 9. Benchmark 100-repo corpus + realworld-bench (+ HTML & paper draft) ==="
"$BIN" gen-corpus --out "$CORPUS100" --count 100
"$BIN" bench --corpus "$CORPUS100" --truth "${CORPUS100}/ground-truth.json" --out "${OUT}/bench.json"
"$BIN" bench-report --in "${OUT}/bench.json" --html "${OUT}/bench-report.html" --paper "${OUT}/PAPER_DRAFT.md"
"$BIN" bench --corpus "$CORPUS_REAL" --truth "${CORPUS_REAL}/ground-truth.json" --out "${OUT}/bench-realworld.json"
"$BIN" tlog-root --tlog "${OUT}/tlog.jsonl"

echo "=== 10. Dogfood OpenPQC on itself & aggregate multi-service fleet portfolio ==="
"$BIN" scan --target "$ROOT" --out "${OUT}/openpqc-self-cbom.json"
"$BIN" policy --cbom "${OUT}/openpqc-self-cbom.json" --profile nist-ir-8547 --out "${OUT}/policies/openpqc-self-policy.json"
"$BIN" evidence --artifact openpqc-v1.1.0 --cbom "${OUT}/openpqc-self-cbom.json" --policy "${OUT}/policies/openpqc-self-policy.json" --key "${OUT}/keys/demo.private.json" --tlog "${OUT}/tlog.jsonl" --out "${OUT}/openpqc-self.dsse.json"
"$VERIFY" --envelope "${OUT}/openpqc-self.dsse.json" --trust-root "${OUT}/keys" --cbom "${OUT}/openpqc-self-cbom.json" --policy "${OUT}/policies/openpqc-self-policy.json" --tlog "${OUT}/tlog.jsonl"
"$BIN" portfolio --dir "${OUT}/policies" --out "${OUT}/portfolio.json" --html "${OUT}/portfolio.html"

echo "=== 11. Generate standalone offline interactive dashboard.html ==="
"$BIN" dashboard --dir "$OUT" --out "${OUT}/dashboard.html"

echo "Demo & benchmark artifacts written to: ${OUT}"
