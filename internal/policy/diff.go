package policy

import (
	"fmt"
	"sort"
	"strings"

	"github.com/openpqc/openpqc/internal/contracts"
)

type PolicyDiff struct {
	BaselineDecision string   `json:"baselineDecision"`
	CurrentDecision  string   `json:"currentDecision"`
	RiskDelta        float64  `json:"riskDelta"`
	NewFindings      []string `json:"newFindings"`
	ResolvedFindings []string `json:"resolvedFindings"`
}

func DiffPolicy(baseline, current contracts.PolicyOutput) PolicyDiff {
	key := func(f contracts.PolicyFinding) string {
		return fmt.Sprintf("%s|%s|%s|%s", f.RuleID, f.Severity, f.Algorithm, f.Location)
	}
	bSet := map[string]bool{}
	cSet := map[string]bool{}
	for _, f := range baseline.Findings {
		if !f.Waived {
			bSet[key(f)] = true
		}
	}
	for _, f := range current.Findings {
		if !f.Waived {
			cSet[key(f)] = true
		}
	}
	d := PolicyDiff{
		BaselineDecision: baseline.Decision,
		CurrentDecision:  current.Decision,
		RiskDelta:        round1(current.RiskScore - baseline.RiskScore),
	}
	for k := range cSet {
		if !bSet[k] {
			d.NewFindings = append(d.NewFindings, k)
		}
	}
	for k := range bSet {
		if !cSet[k] {
			d.ResolvedFindings = append(d.ResolvedFindings, k)
		}
	}
	sort.Strings(d.NewFindings)
	sort.Strings(d.ResolvedFindings)
	return d
}

// RenderPRComment formats a concise markdown PR comment suitable for GitHub/GitLab bots.
func RenderPRComment(d PolicyDiff) string {
	var b strings.Builder
	b.WriteString("### OpenPQC Policy Delta\n\n")
	b.WriteString(fmt.Sprintf("- **Decision:** `%s` → `%s` | **Risk Δ:** `%+.1f`\n", d.BaselineDecision, d.CurrentDecision, d.RiskDelta))
	b.WriteString(fmt.Sprintf("- **New violations:** %d | **Resolved:** %d\n\n", len(d.NewFindings), len(d.ResolvedFindings)))
	if len(d.NewFindings) > 0 {
		b.WriteString("**New Findings:**\n")
		for _, n := range d.NewFindings {
			b.WriteString("- `" + n + "`\n")
		}
	}
	if len(d.ResolvedFindings) > 0 {
		b.WriteString("\n**Resolved Findings:**\n")
		for _, r := range d.ResolvedFindings {
			b.WriteString("- `" + r + "`\n")
		}
	}
	return b.String()
}
