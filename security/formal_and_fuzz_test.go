package security_test

import (
	"testing"
	"time"

	"github.com/openpqc/openpqc/internal/contracts"
	"github.com/openpqc/openpqc/internal/evidence"
	"github.com/openpqc/openpqc/internal/gate"
	"github.com/openpqc/openpqc/internal/policy"
	"github.com/openpqc/openpqc/internal/probe"
)

// Formal property tests for OpenPQC policy & gate semantics (SPEC-003 / Squad 7).
func TestFormalPolicyMonotonicityAndFailClosedProperties(t *testing.T) {
	baseCBOM := contracts.CBOM{
		BOMFormat: contracts.CycloneDXFormat, SpecVersion: contracts.CycloneDXSpecVer, Version: 1,
		Metadata: contracts.CBOMMetadata{Timestamp: contracts.NowRFC3339()},
		Components: []contracts.CBOMComponent{{
			Type: "cryptographic-asset", BOMRef: "c1", Name: "RSA-2048",
			Properties: []contracts.Property{{Name: "openpqc:quantumRisk", Value: contracts.RiskHigh}},
		}},
	}
	if errs := contracts.ValidateCBOM(baseCBOM); len(errs) > 0 {
		t.Fatalf("CBOM contract failed: %v", errs)
	}

	now := time.Now().UTC()
	nist, err := policy.Evaluate(contracts.PolicyInput{SchemaVersion: contracts.SchemaVersion, Profile: "nist-ir-8547", CBOM: baseCBOM}, "", now)
	if err != nil {
		t.Fatal(err)
	}
	cnsa, err := policy.Evaluate(contracts.PolicyInput{SchemaVersion: contracts.SchemaVersion, Profile: "cnsa-2.0", CBOM: baseCBOM}, "", now)
	if err != nil {
		t.Fatal(err)
	}
	if errs := contracts.ValidatePolicyOutput(nist); len(errs) > 0 {
		t.Fatalf("NIST policy output contract failed: %v", errs)
	}
	// Property 1: CNSA 2.0 is strictly at least as strict as NIST IR 8547.
	if cnsa.RiskScore < nist.RiskScore || cnsa.Summary.BlockingErrors < nist.Summary.BlockingErrors {
		t.Fatalf("monotonicity violation: cnsa=%+v nist=%+v", cnsa.Summary, nist.Summary)
	}

	// Property 2: Higher exposure/sensitivity never decreases risk score.
	lowCtx, _ := policy.Evaluate(contracts.PolicyInput{
		SchemaVersion: contracts.SchemaVersion, Profile: "nist-ir-8547", CBOM: baseCBOM,
		AssetContext: contracts.AssetContext{Criticality: "low", Exposure: "internal", DataSensitivity: "public", RetentionYears: 1},
	}, "", now)
	highCtx, _ := policy.Evaluate(contracts.PolicyInput{
		SchemaVersion: contracts.SchemaVersion, Profile: "nist-ir-8547", CBOM: baseCBOM,
		AssetContext: contracts.AssetContext{Criticality: "critical", Exposure: "internet", DataSensitivity: "classified", RetentionYears: 20},
	}, "", now)
	if highCtx.RiskScore < lowCtx.RiskScore {
		t.Fatalf("context monotonicity violation: high=%.1f < low=%.1f", highCtx.RiskScore, lowCtx.RiskScore)
	}

	// Property 3: Unreachable probe target triggers exit code 5 in fail-closed mode.
	unreachProbe := &contracts.ProbeReport{
		SchemaVersion: contracts.SchemaVersion, Timestamp: contracts.NowRFC3339(),
		Results: []contracts.ProbeResult{{Target: "dead.local:443", Protocol: "tls", Reachable: false, Error: "dial timeout"}},
	}
	pUnreach, _ := policy.Evaluate(contracts.PolicyInput{SchemaVersion: contracts.SchemaVersion, Profile: "nist-ir-8547", CBOM: baseCBOM, ProbeReport: unreachProbe}, "", now)
	gr := gate.EvaluateGate(pUnreach, 0, false, true)
	if gr.ExitCode != contracts.ExitTargetUnavail {
		t.Fatalf("expected ExitTargetUnavail (5), got %d", gr.ExitCode)
	}

	// Property 4: Probe drift detects downgrade from hybrid PQC to classical.
	base := contracts.ProbeReport{Results: []contracts.ProbeResult{{Target: "svc:443", TLSVersion: "TLSv1.3", CipherSuite: "TLS_AES_256_GCM_SHA384", NegotiatedGroup: "X25519MLKEM768", PQCHybridSupported: true}}}
	cur := contracts.ProbeReport{Results: []contracts.ProbeResult{{Target: "svc:443", TLSVersion: "TLSv1.3", CipherSuite: "TLS_AES_128_GCM_SHA256", NegotiatedGroup: "X25519", PQCHybridSupported: false}}}
	drift := probe.CompareDrift(base, cur)
	if len(drift) < 3 {
		t.Fatalf("expected >=3 drift items (group, cipherSuite, pqcHybridSupported), got %+v", drift)
	}
}

func FuzzVerifyEnvelopeNeverPanics(f *testing.F) {
	f.Add(`{}`)
	f.Add(`{"payloadType":"application/vnd.in-toto+json","payload":"!!!","signatures":[]}`)
	f.Fuzz(func(t *testing.T, data string) {
		dir := t.TempDir()
		p := dir + "/env.json"
		tr := dir + "/tr.json"
		_ = contracts.WriteJSONFile(tr, contracts.TrustRoot{KeyID: "k", PublicKeyB64: "AAAA"})
		_ = contracts.WriteJSONFile(p, map[string]string{"raw": data})
		_ = evidence.Verify(evidence.VerifyRequest{EnvelopePath: p, TrustRootPath: tr})
	})
}
