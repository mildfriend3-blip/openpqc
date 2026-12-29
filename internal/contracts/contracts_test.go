package contracts_test

import (
	"testing"

	"github.com/openpqc/openpqc/internal/contracts"
)

func TestValidateCBOMPolicyAndAdapterContracts(t *testing.T) {
	cbom := contracts.CBOM{
		BOMFormat:   contracts.CycloneDXFormat,
		SpecVersion: contracts.CycloneDXSpecVer,
		Version:     1,
		Metadata:    contracts.CBOMMetadata{Timestamp: contracts.NowRFC3339()},
		Components: []contracts.CBOMComponent{{
			Type:   "cryptographic-asset",
			BOMRef: "crypto-0001",
			Name:   "ML-KEM-768",
		}},
	}
	if errs := contracts.ValidateCBOM(cbom); len(errs) != 0 {
		t.Fatalf("expected valid CBOM, got %v", errs)
	}

	dup := cbom
	dup.Components = append(dup.Components, dup.Components[0])
	if errs := contracts.ValidateCBOM(dup); len(errs) == 0 {
		t.Fatal("expected duplicate bom-ref error")
	}

	if errs := contracts.ValidatePolicyOutput(contracts.PolicyOutput{
		PolicyVersion: "2026.1", Profile: "nist-ir-8547", Decision: "pass", RiskScore: 0, Timestamp: contracts.NowRFC3339(),
	}); len(errs) != 0 {
		t.Fatalf("expected valid policy output, got %v", errs)
	}
	if errs := contracts.ValidatePolicyOutput(contracts.PolicyOutput{Decision: "bogus", RiskScore: 150}); len(errs) < 3 {
		t.Fatalf("expected multiple validation errors, got %v", errs)
	}

	if errs := contracts.ValidateAdapterResponse(contracts.AdapterResponse{
		ProtocolVersion: contracts.AdapterProtocolV1,
		Adapter:         contracts.AdapterInfo{Name: "test"},
		Findings:        []contracts.AdapterFinding{{Algorithm: "RSA-2048", Confidence: 0.9}},
	}); len(errs) != 0 {
		t.Fatalf("expected valid adapter response, got %v", errs)
	}
}
