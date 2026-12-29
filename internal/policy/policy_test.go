package policy_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/openpqc/openpqc/internal/contracts"
	"github.com/openpqc/openpqc/internal/policy"
)

func TestPolicyRiskSensitivityPortfolioAndSARIF(t *testing.T) {
	now := time.Now().UTC()
	cbom := contracts.CBOM{
		BOMFormat: contracts.CycloneDXFormat, SpecVersion: contracts.CycloneDXSpecVer, Version: 1,
		Components: []contracts.CBOMComponent{
			{Type: "cryptographic-asset", BOMRef: "c1", Name: "RSA-2048",
				Evidence:   &contracts.ComponentEvid{Occurrences: []contracts.Occurrence{{Location: "svc/auth.go", Line: 10}}},
				Properties: []contracts.Property{{Name: "openpqc:quantumRisk", Value: contracts.RiskHigh}, {Name: "openpqc:family", Value: "RSA"}}},
			{Type: "cryptographic-asset", BOMRef: "c2", Name: "ML-KEM-768",
				Properties: []contracts.Property{{Name: "openpqc:quantumRisk", Value: contracts.RiskSafe}}},
		},
	}

	low, err := policy.Evaluate(contracts.PolicyInput{
		SchemaVersion: contracts.SchemaVersion, Profile: "nist-ir-8547",
		AssetContext: contracts.AssetContext{DataSensitivity: "public", RetentionYears: 1},
		CBOM:         cbom,
	}, "", now)
	if err != nil {
		t.Fatal(err)
	}
	high, err := policy.Evaluate(contracts.PolicyInput{
		SchemaVersion: contracts.SchemaVersion, Profile: "cnsa-2.0",
		AssetContext: contracts.AssetContext{Criticality: "critical", Exposure: "internet", DataSensitivity: "classified", RetentionYears: 15},
		CBOM:         cbom,
	}, "", now)
	if err != nil {
		t.Fatal(err)
	}
	if high.RiskScore <= low.RiskScore || high.Decision != "fail" {
		t.Fatalf("expected higher risk and fail under CNSA classified context: low=%.1f high=%.1f decision=%s", low.RiskScore, high.RiskScore, high.Decision)
	}

	sarif := policy.ExportSARIF(high)
	if sarif["version"] != "2.1.0" {
		t.Fatalf("expected SARIF 2.1.0, got %v", sarif["version"])
	}

	dir := t.TempDir()
	_ = contracts.WriteJSONFile(filepath.Join(dir, "auth-policy.json"), high)
	_ = contracts.WriteJSONFile(filepath.Join(dir, "billing-policy.json"), low)
	_ = os.WriteFile(filepath.Join(dir, "ignore-me.txt"), []byte("x"), 0o644)

	port, err := policy.AggregatePortfolio(dir, now)
	if err != nil {
		t.Fatal(err)
	}
	if port.ServiceCount != 2 || port.FailCount != 1 || port.PassCount != 1 {
		t.Fatalf("unexpected portfolio rollup: %+v", port)
	}
	html := policy.RenderPortfolioHTML(port)
	if !strings.Contains(html, "OpenPQC Organization Fleet Posture") {
		t.Fatal("missing portfolio HTML heading")
	}
}
