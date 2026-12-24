package security_test

import (
	"archive/zip"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/openpqc/openpqc/internal/bench"
	"github.com/openpqc/openpqc/internal/bundle"
	"github.com/openpqc/openpqc/internal/contracts"
	"github.com/openpqc/openpqc/internal/dashboard"
	"github.com/openpqc/openpqc/internal/evidence"
	"github.com/openpqc/openpqc/internal/gate"
	"github.com/openpqc/openpqc/internal/policy"
	"github.com/openpqc/openpqc/internal/probe"
	"github.com/openpqc/openpqc/internal/scan"
)

func TestBundleZipSlipRejected(t *testing.T) {
	zipPath := filepath.Join(t.TempDir(), "evil.zip")
	f, err := os.Create(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	w, _ := zw.Create("SHA256SUMS")
	_, _ = w.Write([]byte("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  ../escape.exe\n"))
	_ = zw.Close()
	_ = f.Close()

	vr := bundle.VerifyZipBundle(zipPath)
	if vr.Valid {
		t.Fatal("expected zip-slip path traversal to be rejected")
	}
}

func TestManifestScanningBlockCommentsAndCBOMDiff(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module ex\nrequire github.com/cloudflare/circl v1.5.0\nrequire golang.org/x/crypto v0.31.0\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte("cryptography>=44.0\nliboqs-python==0.10.0\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "decoy.go"), []byte("//go:build ignore\npackage d\n/*\nmd5.Sum(nil)\nrsa.GenerateKey(nil, 1024)\n*/\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "decoy.py"), []byte("\"\"\"\nhashlib.sha1(b'x')\n\"\"\"\n"), 0o644)

	cbom, err := scan.Scan(scan.Options{RootDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if len(cbom.Components) != 4 {
		raw, _ := json.MarshalIndent(cbom.Components, "", "  ")
		t.Fatalf("expected 4 manifest findings (0 block-comment/docstring decoys), got %d:\n%s", len(cbom.Components), string(raw))
	}
	empty := contracts.CBOM{BOMFormat: contracts.CycloneDXFormat, SpecVersion: contracts.CycloneDXSpecVer, Version: 1}
	diff := scan.DiffCBOM(empty, cbom)
	if len(diff.Added) != 4 || len(diff.Removed) != 0 {
		t.Fatalf("unexpected CBOM diff: %+v", diff)
	}
}

func TestPolicyDiffAndPRComment(t *testing.T) {
	base := contracts.PolicyOutput{Decision: "pass", RiskScore: 0}
	cur := contracts.PolicyOutput{
		Decision: "fail", RiskScore: 35,
		Findings: []contracts.PolicyFinding{{RuleID: "NIST-001", Severity: "error", Algorithm: "MD5", Location: "a.go"}},
	}
	d := policy.DiffPolicy(base, cur)
	if len(d.NewFindings) != 1 || d.RiskDelta != 35 {
		t.Fatalf("unexpected policy diff: %+v", d)
	}
	md := policy.RenderPRComment(d)
	if !strings.Contains(md, "NIST-001") || !strings.Contains(md, "+35.0") {
		t.Fatalf("unexpected PR comment markdown: %s", md)
	}
}

func TestMerkleRootAndMultiTrustRootRotation(t *testing.T) {
	dir := t.TempDir()
	k1, _ := evidence.GenerateKeyPair(dir, "k1", "old key")
	k2, _ := evidence.GenerateKeyPair(dir, "k2", "new key")
	cbomPath := filepath.Join(dir, "cbom.json")
	polPath := filepath.Join(dir, "policy.json")
	tlogPath := filepath.Join(dir, "tlog.jsonl")
	_ = contracts.WriteJSONFile(cbomPath, contracts.CBOM{BOMFormat: "CycloneDX", SpecVersion: "1.6", Version: 1, Metadata: contracts.CBOMMetadata{Timestamp: contracts.NowRFC3339()}})
	_ = contracts.WriteJSONFile(polPath, contracts.PolicyOutput{PolicyVersion: "2026.1", Profile: "nist-ir-8547", Decision: "pass", Timestamp: contracts.NowRFC3339()})

	env1, _, err := evidence.Sign(evidence.SignRequest{CBOMPath: cbomPath, PolicyPath: polPath, PrivateKeyPath: k1.PrivateKeyPath, TLogPath: tlogPath})
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = evidence.Sign(evidence.SignRequest{CBOMPath: cbomPath, PolicyPath: polPath, PrivateKeyPath: k2.PrivateKeyPath, TLogPath: tlogPath})
	if err != nil {
		t.Fatal(err)
	}
	envPath := filepath.Join(dir, "env1.json")
	_ = contracts.WriteJSONFile(envPath, env1)

	root, count, err := evidence.TLogMerkleRoot(tlogPath)
	if err != nil || count != 2 || len(root) != 64 {
		t.Fatalf("unexpected merkle root: root=%s count=%d err=%v", root, count, err)
	}
	vr := evidence.VerifyWithAnyTrustRoot(envPath, []string{k2.TrustRootPath, k1.TrustRootPath}, cbomPath, polPath, tlogPath)
	if !vr.Valid {
		t.Fatalf("multi-trust-root verification failed: %v", vr.Errors)
	}
}

func TestProbeAllowlistAndMockIKEv2(t *testing.T) {
	// Allowlist blocks unapproved target.
	rep := probe.Run(probe.Options{
		Targets:   []string{"example.com:443"},
		Allowlist: []string{"127.0.0.1"},
	})
	if len(rep.Results) != 1 || rep.Results[0].Reachable || !strings.Contains(rep.Results[0].Error, "allowlist") {
		t.Fatalf("expected allowlist rejection, got %+v", rep.Results)
	}

	// Mock UDP IKEv2 responder.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 128)
		n, addr, err := pc.ReadFrom(buf)
		if err == nil && n >= 28 {
			_, _ = pc.WriteTo(buf[:n], addr)
		}
	}()
	ike := probe.ProbeIKEv2(pc.LocalAddr().String(), 2*time.Second)
	if !ike.Reachable || ike.TLSVersion != "IKEv2" {
		t.Fatalf("expected reachable IKEv2 response, got %+v", ike)
	}
}

func TestAllGateExitCodesAndDashboardRender(t *testing.T) {
	if gate.EvaluateGate(contracts.PolicyOutput{Profile: "nist-ir-8547"}, 0, false, true).ExitCode != contracts.ExitPass {
		t.Fatal("expected ExitPass (0)")
	}
	if gate.EvaluateGate(contracts.PolicyOutput{Profile: "nist-ir-8547", Summary: contracts.PolicySummary{BlockingErrors: 1}}, 0, false, true).ExitCode != contracts.ExitPolicyViolation {
		t.Fatal("expected ExitPolicyViolation (2)")
	}
	if gate.EvaluateGate(contracts.PolicyOutput{Profile: "nist-ir-8547", Findings: []contracts.PolicyFinding{{RuleID: "PROBE-UNREACHABLE"}}}, 0, false, true).ExitCode != contracts.ExitTargetUnavail {
		t.Fatal("expected ExitTargetUnavail (5)")
	}
	// Render dashboard & bench report cleanly.
	d := dashboard.Data{GeneratedAt: contracts.NowRFC3339(), RiskCounts: map[string]int{"critical": 1, "safe": 2}}
	h, err := dashboard.RenderHTML(d)
	if err != nil || !strings.Contains(h, "OpenPQC") {
		t.Fatalf("dashboard render failed: %v", err)
	}
	br := contracts.BenchReport{Timestamp: contracts.NowRFC3339(), CorpusPath: "test", Metrics: contracts.BenchMetrics{Precision: 1, Recall: 1, F1: 1}}
	if !strings.Contains(bench.RenderPaperMarkdown(br), "PQC-MigBench") || !strings.Contains(bench.RenderHTML(br), "PQC-MigBench") {
		t.Fatal("bench report rendering failed")
	}
}
