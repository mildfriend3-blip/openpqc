package evidence

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"strings"

	"github.com/openpqc/openpqc/internal/contracts"
)

// ExportGraphMermaid converts the evidence graph inside a DSSE envelope to a Mermaid flowchart.
func ExportGraphMermaid(env contracts.DSSEEnvelope) (string, error) {
	payload, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return "", err
	}
	var stmt contracts.InTotoStatement
	if err := json.Unmarshal(payload, &stmt); err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString("flowchart LR\n")
	for _, n := range stmt.Predicate.EvidenceGraph.Nodes {
		label := strings.ReplaceAll(n.Label, `"`, `'`)
		b.WriteString(fmt.Sprintf("  %s[\"%s: %s\"]\n", n.ID, n.Kind, label))
	}
	for _, e := range stmt.Predicate.EvidenceGraph.Edges {
		b.WriteString(fmt.Sprintf("  %s -->|%s| %s\n", e.From, e.Relation, e.To))
	}
	return b.String(), nil
}

// RenderAuditHTML builds a standalone air-gap-safe auditor HTML report from a DSSE envelope + VerifyResult.
func RenderAuditHTML(env contracts.DSSEEnvelope, vr VerifyResult) string {
	var stmt contracts.InTotoStatement
	if raw, err := base64.StdEncoding.DecodeString(env.Payload); err == nil {
		_ = json.Unmarshal(raw, &stmt)
	}
	status := "VERIFIED"
	cls := "pass"
	if !vr.Valid {
		status = "FAILED"
		cls = "fail"
	}
	var b strings.Builder
	b.WriteString(`<!doctype html><html lang="en"><head><meta charset="utf-8"><title>OpenPQC Audit Evidence Report</title>
<style>body{font-family:system-ui,sans-serif;background:#0d1117;color:#e6edf3;max-width:960px;margin:2rem auto;padding:0 1rem}
.card{background:#161b22;border:1px solid #30363d;border-radius:10px;padding:1rem 1.25rem;margin-bottom:1rem}
.pass{color:#3fb950;font-weight:700}.fail{color:#f85149;font-weight:700}code{color:#79c0ff}
table{width:100%;border-collapse:collapse}th,td{border:1px solid #30363d;padding:.5rem;text-align:left;font-size:.88rem}th{background:#0d1117}</style></head><body>`)
	b.WriteString(fmt.Sprintf("<h1>OpenPQC Air-Gapped Audit Report</h1><div class='card'>Verification Status: <span class='%s'>%s</span> | KeyID: <code>%s</code> | Profile: <code>%s</code> | Decision: <code>%s</code> | Risk: <code>%.1f</code></div>",
		cls, status, html.EscapeString(vr.KeyID), html.EscapeString(stmt.Predicate.PolicyProfile), html.EscapeString(stmt.Predicate.Decision), stmt.Predicate.RiskScore))
	b.WriteString("<div class='card'><h2>Checks</h2><ul>")
	for _, c := range vr.Checks {
		b.WriteString("<li><code>" + html.EscapeString(c) + "</code></li>")
	}
	for _, e := range vr.Errors {
		b.WriteString("<li class='fail'>" + html.EscapeString(e) + "</li>")
	}
	b.WriteString("</ul></div>")
	b.WriteString("<div class='card'><h2>Evidence Graph</h2><table><thead><tr><th>From</th><th>Relation</th><th>To</th></tr></thead><tbody>")
	for _, e := range stmt.Predicate.EvidenceGraph.Edges {
		b.WriteString(fmt.Sprintf("<tr><td><code>%s</code></td><td>%s</td><td><code>%s</code></td></tr>", html.EscapeString(e.From), html.EscapeString(e.Relation), html.EscapeString(e.To)))
	}
	b.WriteString("</tbody></table></div>")
	b.WriteString("</body></html>\n")
	return b.String()
}
