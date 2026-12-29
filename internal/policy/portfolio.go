package policy

import (
	"fmt"
	"html"
	"io/fs"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/openpqc/openpqc/internal/contracts"
)

// AggregatePortfolio rolls up all policy output JSON files under rootDir into an organization/fleet posture report.
func AggregatePortfolio(rootDir string, now time.Time) (contracts.PortfolioReport, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	rep := contracts.PortfolioReport{
		SchemaVersion: contracts.SchemaVersion,
		Timestamp:     now.UTC().Format(time.RFC3339),
		Services:      []contracts.PortfolioService{},
	}

	actionCounts := map[string]int{}
	err := filepath.WalkDir(rootDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil || d.IsDir() {
			return nil
		}
		if !strings.HasSuffix(strings.ToLower(d.Name()), ".json") {
			return nil
		}
		var po contracts.PolicyOutput
		if err := contracts.ReadJSONFile(path, &po); err != nil {
			return nil
		}
		if po.Profile == "" || (po.Decision != "pass" && po.Decision != "fail" && po.Decision != "waived") || len(contracts.ValidatePolicyOutput(po)) > 0 {
			return nil
		}
		rel, _ := filepath.Rel(rootDir, path)
		rel = filepath.ToSlash(rel)
		svcName := strings.TrimSuffix(filepath.Base(rel), ".json")
		svcName = strings.TrimSuffix(svcName, "-policy")
		svcName = strings.TrimSuffix(svcName, ".policy")
		if svcName == "policy" {
			parent := filepath.Base(filepath.Dir(path))
			if parent != "." && parent != "" {
				svcName = parent
			}
		}

		rep.ServiceCount++
		switch po.Decision {
		case "pass":
			rep.PassCount++
		case "waived":
			rep.WaivedCount++
		case "fail":
			rep.FailCount++
		}
		if po.RiskScore > rep.MaxRiskScore {
			rep.MaxRiskScore = po.RiskScore
		}
		rep.AverageRiskScore += po.RiskScore
		rep.TotalFindings += po.Summary.TotalFindings
		rep.TotalBlocking += po.Summary.BlockingErrors
		rep.TotalWarnings += po.Summary.Warnings
		rep.TotalWaived += po.Summary.WaivedCount
		rep.TotalPQCSafe += po.Summary.PQCSafeCount
		rep.TotalHybrid += po.Summary.HybridCount

		rep.Services = append(rep.Services, contracts.PortfolioService{
			Service:        svcName,
			Path:           rel,
			Profile:        po.Profile,
			Decision:       po.Decision,
			RiskScore:      po.RiskScore,
			BlockingErrors: po.Summary.BlockingErrors,
			Warnings:       po.Summary.Warnings,
			WaivedCount:    po.Summary.WaivedCount,
			PQCSafeCount:   po.Summary.PQCSafeCount,
			HybridCount:    po.Summary.HybridCount,
			Timestamp:      po.Timestamp,
		})

		for _, w := range po.AppliedWaivers {
			if exp, err := parseExpiry(w.ExpiresAt); err == nil {
				days := int(exp.Sub(now).Hours() / 24)
				if days <= 30 {
					rep.ExpiringWaivers = append(rep.ExpiringWaivers, contracts.ExpiringWaiver{
						Service:   svcName,
						WaiverID:  w.ID,
						Owner:     w.Owner,
						ExpiresAt: w.ExpiresAt,
						DaysLeft:  days,
					})
				}
			}
		}

		for _, act := range po.RequiredActions {
			actionCounts[act]++
		}
		return nil
	})
	if err != nil {
		return contracts.PortfolioReport{}, err
	}
	if rep.ServiceCount == 0 {
		return contracts.PortfolioReport{}, fmt.Errorf("no valid OpenPQC policy output JSON files found in %s", rootDir)
	}

	rep.AverageRiskScore = round1(rep.AverageRiskScore / float64(rep.ServiceCount))
	unwaivedVuln := rep.TotalFindings - rep.TotalWaived
	if unwaivedVuln < 0 {
		unwaivedVuln = 0
	}
	denom := rep.TotalPQCSafe + rep.TotalHybrid + unwaivedVuln
	if denom > 0 {
		rep.ReadinessPercent = round1(100.0 * float64(rep.TotalPQCSafe+rep.TotalHybrid) / float64(denom))
	} else {
		rep.ReadinessPercent = 100.0
	}

	sort.Slice(rep.Services, func(i, j int) bool {
		if rep.Services[i].RiskScore != rep.Services[j].RiskScore {
			return rep.Services[i].RiskScore > rep.Services[j].RiskScore
		}
		return rep.Services[i].Service < rep.Services[j].Service
	})
	sort.Slice(rep.ExpiringWaivers, func(i, j int) bool {
		return rep.ExpiringWaivers[i].DaysLeft < rep.ExpiringWaivers[j].DaysLeft
	})

	type kv struct {
		k string
		n int
	}
	var acts []kv
	for k, n := range actionCounts {
		acts = append(acts, kv{k, n})
	}
	sort.Slice(acts, func(i, j int) bool {
		if acts[i].n != acts[j].n {
			return acts[i].n > acts[j].n
		}
		return acts[i].k < acts[j].k
	})
	for i, a := range acts {
		if i >= 10 {
			break
		}
		rep.TopActions = append(rep.TopActions, fmt.Sprintf("[%d service(s)] %s", a.n, a.k))
	}
	return rep, nil
}

// RenderPortfolioHTML writes a zero-CDN executive & auditor fleet migration report.
func RenderPortfolioHTML(rep contracts.PortfolioReport) string {
	var b strings.Builder
	b.WriteString(`<!doctype html><html lang="en"><head><meta charset="utf-8"><title>OpenPQC Fleet Portfolio Report</title>
<style>body{font-family:system-ui,sans-serif;background:#0b0f17;color:#e6edf7;max-width:1080px;margin:2rem auto;padding:0 1rem}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:1rem;margin-bottom:1.25rem}
.card{background:#121826;border:1px solid #233047;border-radius:10px;padding:1rem}.kpi{font-size:1.75rem;font-weight:700}
table{width:100%;border-collapse:collapse}th,td{border:1px solid #233047;padding:.5rem;text-align:left;font-size:.88rem}th{background:#0f1624}
.pass{color:#86efac}.fail{color:#fca5a5}.waived{color:#fcd34d}</style></head><body>`)
	b.WriteString(fmt.Sprintf("<h1>OpenPQC Organization Fleet Posture</h1><p>Generated: <code>%s</code> | Services: <b>%d</b></p>", html.EscapeString(rep.Timestamp), rep.ServiceCount))
	b.WriteString(fmt.Sprintf(`<div class="grid"><div class="card"><div>PQC Readiness</div><div class="kpi">%.1f%%</div></div><div class="card"><div>Avg Risk</div><div class="kpi">%.1f / 100</div></div><div class="card"><div>Pass / Waived / Fail</div><div class="kpi">%d / %d / %d</div></div><div class="card"><div>Blocking Errors</div><div class="kpi">%d</div></div></div>`,
		rep.ReadinessPercent, rep.AverageRiskScore, rep.PassCount, rep.WaivedCount, rep.FailCount, rep.TotalBlocking))
	b.WriteString(`<div class="card"><h2>Services Ranked by Risk</h2><table><thead><tr><th>Service</th><th>Profile</th><th>Decision</th><th>Risk</th><th>Blocking</th><th>Warnings</th><th>PQC Safe</th><th>Hybrid</th></tr></thead><tbody>`)
	for _, s := range rep.Services {
		b.WriteString(fmt.Sprintf("<tr><td><code>%s</code></td><td>%s</td><td class='%s'>%s</td><td>%.1f</td><td>%d</td><td>%d</td><td>%d</td><td>%d</td></tr>",
			html.EscapeString(s.Service), html.EscapeString(s.Profile), html.EscapeString(s.Decision), strings.ToUpper(html.EscapeString(s.Decision)),
			s.RiskScore, s.BlockingErrors, s.Warnings, s.PQCSafeCount, s.HybridCount))
	}
	b.WriteString("</tbody></table></div></body></html>\n")
	return b.String()
}
