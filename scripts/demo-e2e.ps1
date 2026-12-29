$ErrorActionPreference = "Continue"
$root = Split-Path -Parent $PSScriptRoot
$out = Join-Path $root "demo-output"
$polDir = Join-Path $out "policies"
New-Item -ItemType Directory -Force -Path $out, $polDir | Out-Null

$bin = Join-Path $root "bin\openpqc.exe"
$verify = Join-Path $root "bin\pqcverify.exe"
$adapter = Join-Path $root "bin\sample-adapter.exe"
$corpus = Join-Path $root "examples\demo-corpus"
$corpus100 = Join-Path $root "examples\migbench-100"
$corpusReal = Join-Path $root "examples\realworld-bench"

Write-Host "`n=== 1. Generate offline Ed25519 signing key & trust root ==="
& $bin keygen --out-dir "$out\keys" --name "demo"

Write-Host "`n=== 2. Scan multi-language corpus + external KMS adapter -> CycloneDX 1.6 CBOM ==="
& $bin scan --target $corpus --adapters $adapter --out "$out\cbom.json"

Write-Host "`n=== 3. Evaluate NIST IR 8547 policy + waivers + SARIF 2.1.0 ==="
& $bin policy --cbom "$out\cbom.json" --profile nist-ir-8547 --waivers "$corpus\waivers.json" --criticality high --exposure internet --data-sensitivity regulated --out "$out\policy.json" --sarif "$out\openpqc.sarif"
Copy-Item -Force "$out\policy.json" "$polDir\demo-corpus-policy.json"

Write-Host "`n=== 4. Enforce fail-closed CI gate & emit approval-gated PR plan ==="
& $bin gate --policy "$out\policy.json" --pr-plan "$out\migration-pr.md"
Write-Host "(Expected gate exit code 2 on demo corpus containing MD5/SHA-1/RSA-1024; actual=$LASTEXITCODE)"

Write-Host "`n=== 5. Sign DSSE v1 / in-toto v1 attestation + transparency log ==="
& $bin evidence --artifact demo-corpus --cbom "$out\cbom.json" --policy "$out\policy.json" --key "$out\keys\demo.private.json" --approvals "sec-lead@example.org" --tlog "$out\tlog.jsonl" --out "$out\evidence.dsse.json"

Write-Host "`n=== 6. Independently verify offline with standalone pqcverify ==="
& $verify --envelope "$out\evidence.dsse.json" --trust-root "$out\keys" --cbom "$out\cbom.json" --policy "$out\policy.json" --tlog "$out\tlog.jsonl"

Write-Host "`n=== 7. Export auditor HTML report & Mermaid evidence graph ==="
& $bin audit-report --envelope "$out\evidence.dsse.json" --trust-root "$out\keys\demo.trustroot.json" --cbom "$out\cbom.json" --policy "$out\policy.json" --tlog "$out\tlog.jsonl" --html "$out\audit-report.html" --mermaid "$out\evidence-graph.mmd"

Write-Host "`n=== 8. Run 21-test PQC Conformance & Interop Lab (+ HTML matrix) ==="
& $bin conform --out "$out\conformance.json" --html "$out\conformance.html"

Write-Host "`n=== 9. Benchmark 100-repo corpus + realworld-bench (+ HTML & paper draft) ==="
& $bin gen-corpus --out $corpus100 --count 100
& $bin bench --corpus $corpus100 --truth "$corpus100\ground-truth.json" --out "$out\bench.json"
& $bin bench-report --in "$out\bench.json" --html "$out\bench-report.html" --paper "$out\PAPER_DRAFT.md"
& $bin bench --corpus $corpusReal --truth "$corpusReal\ground-truth.json" --out "$out\bench-realworld.json"
& $bin tlog-root --tlog "$out\tlog.jsonl"

Write-Host "`n=== 10. Dogfood OpenPQC on itself & aggregate multi-service fleet portfolio ==="
& $bin scan --target $root --out "$out\openpqc-self-cbom.json"
& $bin policy --cbom "$out\openpqc-self-cbom.json" --profile nist-ir-8547 --out "$polDir\openpqc-self-policy.json"
& $bin evidence --artifact openpqc-v1.1.0 --cbom "$out\openpqc-self-cbom.json" --policy "$polDir\openpqc-self-policy.json" --key "$out\keys\demo.private.json" --tlog "$out\tlog.jsonl" --out "$out\openpqc-self.dsse.json"
& $verify --envelope "$out\openpqc-self.dsse.json" --trust-root "$out\keys" --cbom "$out\openpqc-self-cbom.json" --policy "$polDir\openpqc-self-policy.json" --tlog "$out\tlog.jsonl"
& $bin portfolio --dir "$polDir" --out "$out\portfolio.json" --html "$out\portfolio.html"

Write-Host "`n=== 11. Generate standalone offline interactive dashboard.html ==="
& $bin dashboard --dir $out --out "$out\dashboard.html"

Write-Host "`nDemo & benchmark artifacts written to: $out"
