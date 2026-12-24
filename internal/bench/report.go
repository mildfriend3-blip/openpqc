package bench

import (
	"fmt"
	"html"
	"strings"

	"github.com/openpqc/openpqc/internal/contracts"
)

// RenderPaperMarkdown generates a reproducible PQC-MigBench research paper draft populated with measured metrics.
func RenderPaperMarkdown(rep contracts.BenchReport) string {
	m := rep.Metrics
	return fmt.Sprintf(`# PQC-MigBench: Reproducible Evaluation of OpenPQC v1.0.0

**Generated:** %s  
**Corpus:** `+"`%s`"+`

## Abstract
We evaluate OpenPQC v1.0.0, a vendor-neutral, offline-capable post-quantum cryptography (PQC) migration platform spanning CycloneDX 1.6 CBOM discovery, hybrid TLS 1.3/SSH-2.0 probing, policy enforcement, conformance testing, and DSSE/in-toto evidence verification.

## Measured Results
| Metric | Value |
|---|---|
| Ground-truth items | %d |
| Detected items | %d |
| True Positives (TP) | %d |
| False Positives (FP) | %d |
| False Negatives (FN) | %d |
| Precision | %.3f |
| Recall | %.3f |
| F1 Score | %.3f |
| False Positive Rate (FPR) | %.3f |
| Scan Duration | %d ms |
| Policy Evaluation Duration | %d ms |
| Conformance + Verify Duration | %d ms |
| TLS Downgrade Detected | %v |
| Negative/Tamper Checks Rejected | %d / %d |

## Methodology
1. Generate labeled multi-language repositories containing broken legacy crypto (MD5, SHA-1), Shor-vulnerable asymmetric crypto (RSA, ECDSA, Ed25519), hybrid/PQC crypto (ML-KEM, ML-DSA, X25519MLKEM768, mlkem768x25519-sha256), and single-line/block comment decoys.
2. Execute `+"`pqcscan`"+` (excluding ground-truth files) and `+"`pqcpolicy`"+` (`+"`nist-ir-8547`"+`).
3. Execute `+"`pqcconform`"+` negative/adversarial trials covering ML-KEM-768/1024 FIPS 203 implicit rejection, TLS/SSH downgrade detection, DSSE tampering, and expired waiver replay.

## Threats to Validity
- Synthetic benchmark fixtures validate precision/recall mechanics and comment-spoof suppression, but do not substitute for manual curation across 100+ external open-source repositories.
- Live internet TLS/SSH middlebox behavior varies across networks and CDNs.

## Reproduction
`+"```powershell\n.\\bin\\openpqc.exe gen-corpus --out examples/migbench-100 --count 100\n.\\bin\\openpqc.exe bench --corpus examples/migbench-100 --truth examples/migbench-100/ground-truth.json --out demo-output/bench.json\n```"+`
`, rep.Timestamp, rep.CorpusPath, m.GroundTruthItems, m.DetectedItems, m.TruePositives, m.FalsePositives, m.FalseNegatives,
		m.Precision, m.Recall, m.F1, m.FalsePositiveRate, m.ScanDurationMs, m.PolicyDurationMs, m.VerifyDurationMs,
		m.DowngradeDetected, m.TamperRejectedCount, m.TamperTotalCount)
}

// RenderHTML produces a standalone zero-CDN benchmark report page.
func RenderHTML(rep contracts.BenchReport) string {
	m := rep.Metrics
	var b strings.Builder
	b.WriteString(`<!doctype html><html lang="en"><head><meta charset="utf-8"><title>PQC-MigBench Report</title>
<style>body{font-family:system-ui,sans-serif;background:#0d1117;color:#e6edf3;max-width:960px;margin:2rem auto;padding:0 1rem}
table{width:100%;border-collapse:collapse;margin-top:1rem}th,td{border:1px solid #30363d;padding:.55rem;text-align:left}th{background:#161b22}
.kpi{display:flex;gap:1rem;flex-wrap:wrap;margin:1rem 0}.card{background:#161b22;border:1px solid #30363d;border-radius:10px;padding:.8rem 1.1rem;min-width:140px}
.big{font-size:1.6rem;font-weight:700;color:#58a6ff}</style></head><body>`)
	b.WriteString(fmt.Sprintf("<h1>PQC-MigBench Report</h1><p>Corpus: <code>%s</code> | Generated: <code>%s</code></p>", html.EscapeString(rep.CorpusPath), html.EscapeString(rep.Timestamp)))
	b.WriteString(fmt.Sprintf("<div class='kpi'><div class='card'><div>Precision</div><div class='big'>%.3f</div></div><div class='card'><div>Recall</div><div class='big'>%.3f</div></div><div class='card'><div>F1</div><div class='big'>%.3f</div></div><div class='card'><div>FPR</div><div class='big'>%.3f</div></div><div class='card'><div>Scan</div><div class='big'>%dms</div></div><div class='card'><div>Tamper</div><div class='big'>%d/%d</div></div></div>",
		m.Precision, m.Recall, m.F1, m.FalsePositiveRate, m.ScanDurationMs, m.TamperRejectedCount, m.TamperTotalCount))
	b.WriteString(fmt.Sprintf("<p>Ground truth: <b>%d</b> | TP: <b>%d</b> | FP: <b>%d</b> | FN: <b>%d</b> | Downgrade detected: <b>%v</b></p>",
		m.GroundTruthItems, m.TruePositives, m.FalsePositives, m.FalseNegatives, m.DowngradeDetected))
	b.WriteString("</body></html>\n")
	return b.String()
}
