package policy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/openpqc/openpqc/internal/contracts"
)

type ProfileSpec struct {
	Name        string            `json:"name"`
	Version     string            `json:"version"`
	StandardRef string            `json:"standardRef"`
	Description string            `json:"description"`
	Rules       []ProfileRuleSpec `json:"rules"`
}

type ProfileRuleSpec struct {
	RuleID      string   `json:"ruleId"`
	MatchRisks  []string `json:"matchRisks,omitempty"`
	MatchFamily []string `json:"matchFamily,omitempty"`
	Severity    string   `json:"severity"` // error, warning, info
	Deadline    string   `json:"deadline"`
	Message     string   `json:"message"`
	Remediation string   `json:"remediation"`
	BasePoints  float64  `json:"basePoints"`
}

var BuiltinProfiles = map[string]ProfileSpec{
	"nist-ir-8547": {
		Name:        "nist-ir-8547",
		Version:     "2026.1",
		StandardRef: "NIST IR 8547 (Transition to PQC Standards)",
		Description: "Deprecates quantum-vulnerable asymmetric crypto by 2030 and disallows by 2035; immediately blocks classically broken crypto.",
		Rules: []ProfileRuleSpec{
			{RuleID: "NIST-001", MatchRisks: []string{contracts.RiskCritical}, Severity: "error", Deadline: "immediate",
				Message: "Classically broken or critically weak cryptography detected (MD5/SHA-1/RC4/DES/RSA-1024/DSA).",
				Remediation: "Replace immediately with SHA-256/SHA-384, AES-256-GCM, or ML-KEM/ML-DSA.", BasePoints: 25},
			{RuleID: "NIST-002", MatchRisks: []string{contracts.RiskHigh}, Severity: "warning", Deadline: "2030-deprecated / 2035-disallowed",
				Message: "Quantum-vulnerable public-key or legacy TLS algorithm under NIST IR 8547.",
				Remediation: "Schedule migration to ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205), or hybrid mode.", BasePoints: 10},
			{RuleID: "NIST-003", MatchRisks: []string{contracts.RiskMedium}, Severity: "info", Deadline: "2030",
				Message: "Algorithm/protocol requires PQC verification or Grover-margin upgrade.",
				Remediation: "Upgrade AES-128 to AES-256 and confirm hybrid PQC groups on TLS 1.3/SSH.", BasePoints: 4},
		},
	},
	"cnsa-2.0": {
		Name:        "cnsa-2.0",
		Version:     "2026.1",
		StandardRef: "NSA CNSA 2.0",
		Description: "Strict national-security profile: blocks broken crypto, RSA/ECDSA/ECDH/Ed25519/DH, AES-128, and classical-only TLS/SSH endpoints.",
		Rules: []ProfileRuleSpec{
			{RuleID: "CNSA-001", MatchRisks: []string{contracts.RiskCritical}, Severity: "error", Deadline: "immediate",
				Message: "Prohibited classically weak algorithm under CNSA 2.0.",
				Remediation: "Remove immediately; adopt CNSA 2.0 approved algorithms (AES-256, SHA-384/512, ML-KEM-1024, ML-DSA-87).", BasePoints: 30},
			{RuleID: "CNSA-002", MatchRisks: []string{contracts.RiskHigh}, Severity: "error", Deadline: "2027-2030 (strict)",
				Message: "Shor-vulnerable algorithm violates CNSA 2.0 transition target.",
				Remediation: "Migrate to ML-KEM-1024 / ML-DSA-87 / LMS/XMSS.", BasePoints: 18},
			{RuleID: "CNSA-003", MatchFamily: []string{"AES"}, MatchRisks: []string{contracts.RiskMedium}, Severity: "error", Deadline: "2025",
				Message: "AES-128 does not satisfy CNSA 2.0 requirement for AES-256.",
				Remediation: "Upgrade symmetric encryption to AES-256-GCM.", BasePoints: 12},
			{RuleID: "CNSA-004", MatchRisks: []string{contracts.RiskMedium}, Severity: "warning", Deadline: "2027",
				Message: "Protocol configuration requires verification for CNSA 2.0 compliance.",
				Remediation: "Enforce TLS 1.3 with PQC hybrid/CNSA 2.0 suites and AES-256.", BasePoints: 6},
		},
	},
	"eu-uk-pqc": {
		Name:        "eu-uk-pqc",
		Version:     "2026.1",
		StandardRef: "EU Coordinated PQC Roadmap / UK NCSC 2028-2035",
		Description: "Balanced European/UK migration profile blocking broken crypto and high-risk internet-facing gaps with staged 2028/2031/2035 deadlines.",
		Rules: []ProfileRuleSpec{
			{RuleID: "EUUK-001", MatchRisks: []string{contracts.RiskCritical}, Severity: "error", Deadline: "immediate",
				Message: "Legacy/broken cryptography fails EU/UK baseline.",
				Remediation: "Retire immediately and upgrade to modern quantum-safe primitives.", BasePoints: 25},
			{RuleID: "EUUK-002", MatchRisks: []string{contracts.RiskHigh}, Severity: "warning", Deadline: "2028-discovery / 2031-high-priority / 2035-full",
				Message: "Quantum-vulnerable public-key asset tracked under EU/UK roadmap.",
				Remediation: "Prioritize hybrid PQC for external/long-retention systems first.", BasePoints: 10},
			{RuleID: "EUUK-003", MatchRisks: []string{contracts.RiskMedium}, Severity: "info", Deadline: "2031",
				Message: "Configuration/symmetric algorithm needs review for full PQC alignment.",
				Remediation: "Move to TLS 1.3 hybrid and AES-256 where feasible.", BasePoints: 3},
		},
	},
}

// Evaluate computes policy findings, waiver handling, risk score, and migration plan.
func Evaluate(input contracts.PolicyInput, customProfilePath string, now time.Time) (contracts.PolicyOutput, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	prof, err := loadProfile(input.Profile, customProfilePath)
	if err != nil {
		return contracts.PolicyOutput{}, err
	}

	cbomBytes, _ := json.Marshal(input.CBOM)
	profBytes, _ := json.Marshal(prof)
	probeHash := ""
	if input.ProbeReport != nil {
		pb, _ := json.Marshal(input.ProbeReport)
		probeHash = contracts.SHA256Hex(pb)
	}

	out := contracts.PolicyOutput{
		SchemaVersion:   contracts.SchemaVersion,
		PolicyVersion:   prof.Version,
		PolicyHash:      contracts.SHA256Hex(profBytes),
		CBOMHash:        contracts.SHA256Hex(cbomBytes),
		ProbeHash:       probeHash,
		Profile:         prof.Name,
		Findings:        []contracts.PolicyFinding{},
		RequiredActions: []string{},
		MigrationPlan:   []contracts.MigrationStep{},
		Timestamp:       now.UTC().Format(time.RFC3339),
	}

	ctxMult := contextMultiplier(input.AssetContext)
	usedWaivers := map[string]bool{}
	rejected := map[string]contracts.RejectedWaiver{}

	// Pre-validate waiver expiry & required fields.
	validWaivers := []contracts.Waiver{}
	for _, w := range input.Waivers {
		if w.ID == "" || w.Owner == "" || w.Justification == "" {
			rejected[w.ID] = contracts.RejectedWaiver{ID: w.ID, Reason: "missing required owner/justification/id"}
			continue
		}
		exp, err := parseExpiry(w.ExpiresAt)
		if err != nil {
			rejected[w.ID] = contracts.RejectedWaiver{ID: w.ID, Reason: "invalid expiresAt format"}
			continue
		}
		if now.After(exp) {
			rejected[w.ID] = contracts.RejectedWaiver{ID: w.ID, Reason: "waiver expired on " + exp.Format(time.RFC3339)}
			continue
		}
		validWaivers = append(validWaivers, w)
	}

	totalPoints := 0.0
	for _, comp := range input.CBOM.Components {
		risk := contracts.GetProperty(comp.Properties, "openpqc:quantumRisk")
		family := contracts.GetProperty(comp.Properties, "openpqc:family")
		owner := contracts.GetProperty(comp.Properties, "openpqc:owner")
		rem := contracts.GetProperty(comp.Properties, "openpqc:remediation")
		loc := ""
		line := 0
		if comp.Evidence != nil && len(comp.Evidence.Occurrences) > 0 {
			loc = comp.Evidence.Occurrences[0].Location
			line = comp.Evidence.Occurrences[0].Line
		}

		if risk == contracts.RiskSafe {
			out.Summary.PQCSafeCount++
			continue
		}
		if risk == contracts.RiskHybrid {
			out.Summary.HybridCount++
			continue
		}

		rule, matched := matchRule(prof.Rules, risk, family)
		if !matched {
			continue
		}
		msg := rule.Message
		if rem == "" {
			rem = rule.Remediation
		}
		pts := rule.BasePoints * ctxMult
		finding := contracts.PolicyFinding{
			RuleID:      rule.RuleID,
			Severity:    rule.Severity,
			BOMRef:      comp.BOMRef,
			Algorithm:   comp.Name,
			Location:    loc,
			Line:        line,
			Owner:       owner,
			QuantumRisk: risk,
			Message:     msg,
			Remediation: rem,
			Deadline:    rule.Deadline,
			RiskPoints:  round1(pts),
			StandardRef: prof.StandardRef,
		}

		// Apply matching valid waiver (note: waivers are tracked in audit trail!).
		for _, w := range validWaivers {
			if waiverMatches(w, finding) {
				finding.Waived = true
				finding.WaiverID = w.ID
				usedWaivers[w.ID] = true
				break
			}
		}

		out.Findings = append(out.Findings, finding)
		out.Summary.TotalFindings++
		if finding.Waived {
			out.Summary.WaivedCount++
			continue
		}
		totalPoints += pts
		if finding.Severity == "error" {
			out.Summary.BlockingErrors++
		} else if finding.Severity == "warning" {
			out.Summary.Warnings++
		}
	}

	// Include live probe results if supplied.
	if input.ProbeReport != nil {
		for _, pr := range input.ProbeReport.Results {
			if !pr.Reachable {
				out.Findings = append(out.Findings, contracts.PolicyFinding{
					RuleID: "PROBE-UNREACHABLE", Severity: "error", Algorithm: pr.Protocol,
					Location: pr.Target, QuantumRisk: contracts.RiskUnknown,
					Message:     "Endpoint unreachable during fail-closed PQC probe: " + pr.Error,
					Remediation: "Verify connectivity and re-run pqcprobe.",
					RiskPoints:  15 * ctxMult, StandardRef: prof.StandardRef,
				})
				out.Summary.TotalFindings++
				out.Summary.BlockingErrors++
				totalPoints += 15 * ctxMult
				continue
			}
			if pr.DowngradeRisk {
				sev := "warning"
				if prof.Name == "cnsa-2.0" {
					sev = "error"
				}
				f := contracts.PolicyFinding{
					RuleID: "PROBE-DOWNGRADE", Severity: sev, Algorithm: pr.NegotiatedGroup,
					Location: pr.Target, QuantumRisk: contracts.RiskHybrid,
					Message:     "Classical-only fallback succeeded alongside hybrid PQC (downgrade risk).",
					Remediation: pr.Remediation, RiskPoints: 10 * ctxMult, StandardRef: prof.StandardRef,
				}
				out.Findings = append(out.Findings, f)
				out.Summary.TotalFindings++
				if sev == "error" {
					out.Summary.BlockingErrors++
				} else {
					out.Summary.Warnings++
				}
				totalPoints += 10 * ctxMult
			} else if !pr.PQCHybridSupported {
				sev := "warning"
				if prof.Name == "cnsa-2.0" || pr.TLSVersion == "TLSv1.0" || pr.TLSVersion == "TLSv1.1" {
					sev = "error"
				}
				f := contracts.PolicyFinding{
					RuleID: "PROBE-NO-PQC", Severity: sev, Algorithm: pr.NegotiatedGroup,
					Location: pr.Target, QuantumRisk: pr.QuantumRisk,
					Message:     fmt.Sprintf("Endpoint %s did not negotiate hybrid PQC (%s %s).", pr.Target, pr.TLSVersion, pr.NegotiatedGroup),
					Remediation: pr.Remediation, RiskPoints: 14 * ctxMult, StandardRef: prof.StandardRef,
				}
				out.Findings = append(out.Findings, f)
				out.Summary.TotalFindings++
				if sev == "error" {
					out.Summary.BlockingErrors++
				} else {
					out.Summary.Warnings++
				}
				totalPoints += 14 * ctxMult
			}
		}
	}

	for _, w := range validWaivers {
		if usedWaivers[w.ID] {
			out.AppliedWaivers = append(out.AppliedWaivers, w)
		}
	}
	for _, rw := range rejected {
		out.RejectedWaivers = append(out.RejectedWaivers, rw)
	}

	// Smooth diminishing-returns risk curve in [0, 100) so remediation progress in large monorepos produces measurable deltas.
	scaledRisk := 0.0
	if totalPoints > 0 {
		scaledRisk = 100.0 * totalPoints / (totalPoints + 100.0)
	}
	out.RiskScore = round1(scaledRisk)

	// Determine decision.
	switch {
	case out.Summary.BlockingErrors > 0:
		out.Decision = "fail"
	case out.Summary.WaivedCount > 0:
		out.Decision = "waived"
	default:
		out.Decision = "pass"
	}

	out.MigrationPlan = buildMigrationPlan(out.Findings)
	seenAct := map[string]bool{}
	for _, step := range out.MigrationPlan {
		if !seenAct[step.Action] && step.Severity != "info" {
			seenAct[step.Action] = true
			out.RequiredActions = append(out.RequiredActions, fmt.Sprintf("[P%d %s] %s (%d occurrences, due: %s)", step.Priority, step.Algorithm, step.Action, step.Count, step.Deadline))
		}
	}
	return out, nil
}

// OptionalOPAEval invokes local `opa eval` when a Rego file and OPA binary are present.
func OptionalOPAEval(regoPath string, input contracts.PolicyInput) (string, bool, error) {
	opaBin, err := exec.LookPath("opa")
	if err != nil {
		return "", false, nil
	}
	tmp, err := os.CreateTemp("", "openpqc-opa-input-*.json")
	if err != nil {
		return "", true, err
	}
	defer os.Remove(tmp.Name())
	enc, _ := json.Marshal(input)
	_, _ = tmp.Write(enc)
	_ = tmp.Close()

	query := "data.openpqc.nist.decision"
	profLower := strings.ToLower(input.Profile + "|" + regoPath)
	switch {
	case strings.Contains(profLower, "cnsa"):
		query = "data.openpqc.cnsa.decision"
	case strings.Contains(profLower, "eu"):
		query = "data.openpqc.euuk.decision"
	}
	if b, rErr := os.ReadFile(regoPath); rErr == nil && strings.Contains(string(b), "package openpqc\n") {
		query = "data.openpqc.decision"
	}

	cmd := exec.Command(opaBin, "eval", "--format", "json", "-d", regoPath, "-i", tmp.Name(), query)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", true, fmt.Errorf("opa eval failed: %w: %s", err, stderr.String())
	}
	return strings.TrimSpace(stdout.String()), true, nil
}

// ExportSARIF converts PolicyOutput into SARIF 2.1.0 JSON for GitHub/IDE integration.
func ExportSARIF(out contracts.PolicyOutput) map[string]any {
	rulesMap := map[string]map[string]any{}
	var results []map[string]any
	for _, f := range out.Findings {
		if f.Waived {
			continue
		}
		if _, ok := rulesMap[f.RuleID]; !ok {
			rulesMap[f.RuleID] = map[string]any{
				"id":               f.RuleID,
				"name":             f.RuleID,
				"shortDescription": map[string]string{"text": f.Message},
				"help":             map[string]string{"text": f.Remediation},
			}
		}
		level := "note"
		if f.Severity == "error" {
			level = "error"
		} else if f.Severity == "warning" {
			level = "warning"
		}
		line := f.Line
		if line <= 0 {
			line = 1
		}
		results = append(results, map[string]any{
			"ruleId":  f.RuleID,
			"level":   level,
			"message": map[string]string{"text": fmt.Sprintf("%s [%s] — %s", f.Message, f.Algorithm, f.Remediation)},
			"locations": []map[string]any{{
				"physicalLocation": map[string]any{
					"artifactLocation": map[string]string{"uri": filepath.ToSlash(f.Location)},
					"region":           map[string]int{"startLine": line},
				},
			}},
		})
	}
	var sarifRules []map[string]any
	for _, r := range rulesMap {
		sarifRules = append(sarifRules, r)
	}
	sort.Slice(sarifRules, func(i, j int) bool {
		return sarifRules[i]["id"].(string) < sarifRules[j]["id"].(string)
	})
	return map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []map[string]any{{
			"tool": map[string]any{
				"driver": map[string]any{
					"name":           "OpenPQC",
					"version":        contracts.ToolVersion,
					"informationUri": "https://openpqc.dev",
					"rules":          sarifRules,
				},
			},
			"results": results,
		}},
	}
}

func loadProfile(name, customPath string) (ProfileSpec, error) {
	if customPath != "" {
		var p ProfileSpec
		if err := contracts.ReadJSONFile(customPath, &p); err != nil {
			return ProfileSpec{}, err
		}
		return p, nil
	}
	if name == "" {
		name = "nist-ir-8547"
	}
	p, ok := BuiltinProfiles[strings.ToLower(name)]
	if !ok {
		return ProfileSpec{}, fmt.Errorf("unknown policy profile %q (available: nist-ir-8547, cnsa-2.0, eu-uk-pqc)", name)
	}
	return p, nil
}

func matchRule(rules []ProfileRuleSpec, risk, family string) (ProfileRuleSpec, bool) {
	for _, r := range rules {
		riskOK := len(r.MatchRisks) == 0
		for _, mr := range r.MatchRisks {
			if mr == risk {
				riskOK = true
				break
			}
		}
		famOK := len(r.MatchFamily) == 0
		for _, mf := range r.MatchFamily {
			if strings.EqualFold(mf, family) {
				famOK = true
				break
			}
		}
		if riskOK && famOK {
			return r, true
		}
	}
	return ProfileRuleSpec{}, false
}

func waiverMatches(w contracts.Waiver, f contracts.PolicyFinding) bool {
	if w.RuleID != "" && !strings.EqualFold(w.RuleID, f.RuleID) {
		return false
	}
	if w.Algorithm != "" && !strings.Contains(strings.ToLower(f.Algorithm), strings.ToLower(w.Algorithm)) {
		return false
	}
	if w.Location != "" && !strings.Contains(strings.ToLower(f.Location), strings.ToLower(w.Location)) {
		return false
	}
	return w.RuleID != "" || w.Algorithm != "" || w.Location != ""
}

func parseExpiry(s string) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	if t, err := time.Parse("2006-01-02", s); err == nil {
		return t.Add(24*time.Hour - time.Second), nil
	}
	return time.Time{}, fmt.Errorf("cannot parse expiry %q", s)
}

func contextMultiplier(ctx contracts.AssetContext) float64 {
	m := 1.0
	switch strings.ToLower(ctx.Criticality) {
	case "critical":
		m *= 1.4
	case "high":
		m *= 1.2
	case "low":
		m *= 0.7
	}
	switch strings.ToLower(ctx.Exposure) {
	case "internet":
		m *= 1.3
	case "partner":
		m *= 1.1
	}
	switch strings.ToLower(ctx.DataSensitivity) {
	case "public":
		m *= 0.8
	case "confidential":
		m *= 1.15
	case "regulated":
		m *= 1.3
	case "classified":
		m *= 1.5
	}
	if ctx.RetentionYears >= 10 {
		m *= 1.2
	}
	return m
}

func buildMigrationPlan(findings []contracts.PolicyFinding) []contracts.MigrationStep {
	type agg struct {
		step contracts.MigrationStep
		locs map[string]bool
	}
	m := map[string]*agg{}
	for _, f := range findings {
		if f.Waived {
			continue
		}
		key := f.Algorithm + "|" + f.Severity
		a, ok := m[key]
		if !ok {
			a = &agg{
				step: contracts.MigrationStep{
					Algorithm: f.Algorithm,
					Severity:  f.Severity,
					Deadline:  f.Deadline,
					Action:    f.Remediation,
				},
				locs: map[string]bool{},
			}
			m[key] = a
		}
		a.step.Count++
		if f.Location != "" && !a.locs[f.Location] {
			a.locs[f.Location] = true
			a.step.Locations = append(a.step.Locations, f.Location)
		}
	}
	var out []contracts.MigrationStep
	for _, a := range m {
		out = append(out, a.step)
	}
	rank := map[string]int{"error": 0, "warning": 1, "info": 2}
	sort.Slice(out, func(i, j int) bool {
		if rank[out[i].Severity] != rank[out[j].Severity] {
			return rank[out[i].Severity] < rank[out[j].Severity]
		}
		return out[i].Count > out[j].Count
	})
	for i := range out {
		out[i].Priority = i + 1
	}
	return out
}

func round1(v float64) float64 {
	return float64(int(v*10+0.5)) / 10
}
