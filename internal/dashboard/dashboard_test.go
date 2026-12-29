package dashboard_test

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/openpqc/openpqc/internal/contracts"
	"github.com/openpqc/openpqc/internal/dashboard"
)

func TestDashboardLoadAllArtifactsAndRenderHTML(t *testing.T) {
	dir := t.TempDir()
	_ = contracts.WriteJSONFile(filepath.Join(dir, "cbom.json"), contracts.CBOM{
		BOMFormat: contracts.CycloneDXFormat, SpecVersion: contracts.CycloneDXSpecVer, Version: 1,
		Components: []contracts.CBOMComponent{{Type: "cryptographic-asset", BOMRef: "c1", Name: "ML-KEM-768",
			Properties: []contracts.Property{{Name: "openpqc:quantumRisk", Value: contracts.RiskSafe}}}},
	})
	_ = contracts.WriteJSONFile(filepath.Join(dir, "probe.json"), contracts.ProbeReport{
		SchemaVersion: contracts.SchemaVersion, Timestamp: contracts.NowRFC3339(),
		Results: []contracts.ProbeResult{{Target: "api.local:443", Protocol: "tls", Reachable: true, PQCHybridSupported: true, NegotiatedGroup: "X25519MLKEM768", QuantumRisk: contracts.RiskSafe}},
	})
	_ = contracts.WriteJSONFile(filepath.Join(dir, "portfolio.json"), contracts.PortfolioReport{
		SchemaVersion: contracts.SchemaVersion, Timestamp: contracts.NowRFC3339(), ServiceCount: 1, PassCount: 1, ReadinessPercent: 100,
	})

	d := dashboard.LoadFromDir(dir)
	if d.CBOM == nil || d.Probe == nil || d.Portfolio == nil {
		t.Fatalf("expected all loaded artifacts, got %+v", d)
	}
	html, err := dashboard.RenderHTML(d)
	if err != nil || !strings.Contains(html, "X25519MLKEM768") || !strings.Contains(html, "Fleet Portfolio") {
		t.Fatalf("unexpected dashboard HTML render: err=%v", err)
	}
}
