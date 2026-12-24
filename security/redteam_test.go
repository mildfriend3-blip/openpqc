package security_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/openpqc/openpqc/internal/conform"
	"github.com/openpqc/openpqc/internal/contracts"
	"github.com/openpqc/openpqc/internal/evidence"
	"github.com/openpqc/openpqc/internal/gate"
	"github.com/openpqc/openpqc/internal/policy"
	"github.com/openpqc/openpqc/internal/scan"
)

func TestEvidenceRoundTripAndTamperRejection(t *testing.T) {
	dir := t.TempDir()
	kp, err := evidence.GenerateKeyPair(dir, "ci", "redteam test key")
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	otherKP, err := evidence.GenerateKeyPair(dir, "attacker", "wrong key")
	if err != nil {
		t.Fatalf("other keygen: %v", err)
	}

	cbom := contracts.CBOM{
		BOMFormat:   contracts.CycloneDXFormat,
		SpecVersion: contracts.CycloneDXSpecVer,
		Version:     1,
		Metadata:    contracts.CBOMMetadata{Timestamp: contracts.NowRFC3339()},
		Components: []contracts.CBOMComponent{{
			Type: "cryptographic-asset", BOMRef: "c1", Name: "ML-KEM-768",
			Properties: []contracts.Property{{Name: "openpqc:quantumRisk", Value: contracts.RiskSafe}},
		}},
	}
	cbomPath := filepath.Join(dir, "cbom.json")
	if err := contracts.WriteJSONFile(cbomPath, cbom); err != nil {
		t.Fatal(err)
	}

	polOut, err := policy.Evaluate(contracts.PolicyInput{
		SchemaVersion: contracts.SchemaVersion,
		Profile:       "nist-ir-8547",
		CBOM:          cbom,
	}, "", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	polPath := filepath.Join(dir, "policy.json")
	if err := contracts.WriteJSONFile(polPath, polOut); err != nil {
		t.Fatal(err)
	}

	tlogPath := filepath.Join(dir, "tlog.jsonl")
	env, _, err := evidence.Sign(evidence.SignRequest{
		ArtifactName:   "test-svc",
		CBOMPath:       cbomPath,
		PolicyPath:     polPath,
		PrivateKeyPath: kp.PrivateKeyPath,
		Approvals:      []string{"sec-lead@example.org"},
		TLogPath:       tlogPath,
	})
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	envPath := filepath.Join(dir, "evidence.dsse.json")
	if err := contracts.WriteJSONFile(envPath, env); err != nil {
		t.Fatal(err)
	}

	// 1. Legitimate verification passes.
	vr := evidence.Verify(evidence.VerifyRequest{
		EnvelopePath:  envPath,
		TrustRootPath: kp.TrustRootPath,
		CBOMPath:      cbomPath,
		PolicyPath:    polPath,
		TLogPath:      tlogPath,
	})
	if !vr.Valid {
		t.Fatalf("expected valid evidence, got errors: %v", vr.Errors)
	}

	// 2. Wrong trust root rejected.
	if r := evidence.Verify(evidence.VerifyRequest{EnvelopePath: envPath, TrustRootPath: otherKP.TrustRootPath}); r.Valid {
		t.Fatal("wrong trust root must be rejected")
	}

	// 3. Forged CBOM rejected.
	forgedCBOM := filepath.Join(dir, "forged-cbom.json")
	cbom.Components[0].Name = "RSA-1024"
	_ = contracts.WriteJSONFile(forgedCBOM, cbom)
	if r := evidence.Verify(evidence.VerifyRequest{EnvelopePath: envPath, TrustRootPath: kp.TrustRootPath, CBOMPath: forgedCBOM}); r.Valid {
		t.Fatal("forged CBOM digest mismatch must be rejected")
	}

	// 4. Tampered policy output rejected.
	tamperedPol := filepath.Join(dir, "tampered-policy.json")
	badPol := polOut
	badPol.Decision = "fail"
	_ = contracts.WriteJSONFile(tamperedPol, badPol)
	if r := evidence.Verify(evidence.VerifyRequest{EnvelopePath: envPath, TrustRootPath: kp.TrustRootPath, PolicyPath: tamperedPol}); r.Valid {
		t.Fatal("tampered policy binding must be rejected")
	}

	// 5. Modified DSSE payload rejected.
	raw, _ := base64.StdEncoding.DecodeString(env.Payload)
	envTampered := env
	envTampered.Payload = base64.StdEncoding.EncodeToString([]byte(strings.Replace(string(raw), "test-svc", "evil-svc", 1)))
	envBadPath := filepath.Join(dir, "tampered.dsse.json")
	_ = contracts.WriteJSONFile(envBadPath, envTampered)
	if r := evidence.Verify(evidence.VerifyRequest{EnvelopePath: envBadPath, TrustRootPath: kp.TrustRootPath}); r.Valid {
		t.Fatal("tampered DSSE payload must be rejected")
	}

	// 6. Broken transparency log chain rejected.
	tlogBytes, _ := os.ReadFile(tlogPath)
	badTLog := filepath.Join(dir, "bad-tlog.jsonl")
	_ = os.WriteFile(badTLog, []byte(strings.Replace(string(tlogBytes), "00000000", "deadbeef", 1)), 0o644)
	if r := evidence.Verify(evidence.VerifyRequest{EnvelopePath: envPath, TrustRootPath: kp.TrustRootPath, TLogPath: badTLog}); r.Valid {
		t.Fatal("tampered transparency log must be rejected")
	}
}

func TestExpiredWaiverRejected(t *testing.T) {
	cbom := contracts.CBOM{
		BOMFormat: contracts.CycloneDXFormat, SpecVersion: contracts.CycloneDXSpecVer, Version: 1,
		Components: []contracts.CBOMComponent{{
			Type: "cryptographic-asset", BOMRef: "c1", Name: "MD5",
			Properties: []contracts.Property{{Name: "openpqc:quantumRisk", Value: contracts.RiskCritical}},
		}},
	}
	res, err := policy.Evaluate(contracts.PolicyInput{
		SchemaVersion: contracts.SchemaVersion,
		Profile:       "nist-ir-8547",
		CBOM:          cbom,
		Waivers: []contracts.Waiver{{
			ID: "W-OLD", RuleID: "NIST-001", Algorithm: "MD5",
			Owner: "legacy-team", Justification: "old waiver", ExpiresAt: "2020-01-01",
		}},
	}, "", time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision != "fail" {
		t.Fatalf("expected expired waiver to leave decision=fail, got %s", res.Decision)
	}
	if len(res.RejectedWaivers) != 1 {
		t.Fatalf("expected 1 rejected waiver, got %d", len(res.RejectedWaivers))
	}
}

func TestPrivateKeyFilesNeverReadAndCertParsed(t *testing.T) {
	dir := t.TempDir()
	// Write a fake .key file and a PEM private key disguised as .pem.
	_ = os.WriteFile(filepath.Join(dir, "server.key"), []byte("-----BEGIN PRIVATE KEY-----\nSECRET_SHOULD_NEVER_BE_EMITTED\n-----END PRIVATE KEY-----\n"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "disguised.pem"), []byte("-----BEGIN RSA PRIVATE KEY-----\nSECRET_DISGUISED\n-----END RSA PRIVATE KEY-----\n"), 0o600)

	// Generate a real self-signed ECDSA X.509 cert (public cert only).
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "demo.openpqc.local"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	_ = os.WriteFile(filepath.Join(dir, "demo.crt"), certPEM, 0o644)

	cbom, err := scan.Scan(scan.Options{RootDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(cbom)
	if strings.Contains(string(raw), "SECRET_") {
		t.Fatal("private key material leaked into CBOM!")
	}
	if contracts.GetProperty(cbom.Metadata.Properties, "openpqc:privateKeysSkipped") != "2" {
		t.Fatalf("expected 2 private keys skipped, got %s", contracts.GetProperty(cbom.Metadata.Properties, "openpqc:privateKeysSkipped"))
	}
	if len(cbom.Components) != 1 || !strings.Contains(cbom.Components[0].Name, "demo.openpqc.local") {
		t.Fatalf("expected parsed X.509 cert component, got %+v", cbom.Components)
	}
}

func TestWebhookFailClosedAndUIDPreserved(t *testing.T) {
	mux := gate.NewWebhookMux("nist-ir-8547")

	// Missing annotations -> denied with UID preserved.
	reqBody := `{"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview","request":{"uid":"uid-123","object":{"metadata":{"name":"web"}}}}`
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/validate", bytes.NewBufferString(reqBody)))
	var resp struct {
		Response struct {
			UID     string `json:"uid"`
			Allowed bool   `json:"allowed"`
		} `json:"response"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Response.UID != "uid-123" || resp.Response.Allowed {
		t.Fatalf("expected denied uid-123, got %+v", resp.Response)
	}

	// Valid verified pass annotations -> allowed.
	okBody := `{"apiVersion":"admission.k8s.io/v1","kind":"AdmissionReview","request":{"uid":"uid-456","object":{"metadata":{"annotations":{"openpqc.dev/decision":"pass","openpqc.dev/profile":"nist-ir-8547","openpqc.dev/evidence-verified":"true"}}}}}`
	rec2 := httptest.NewRecorder()
	mux.ServeHTTP(rec2, httptest.NewRequest(http.MethodPost, "/validate", bytes.NewBufferString(okBody)))
	_ = json.Unmarshal(rec2.Body.Bytes(), &resp)
	if resp.Response.UID != "uid-456" || !resp.Response.Allowed {
		t.Fatalf("expected allowed uid-456, got %+v", resp.Response)
	}
}

func TestConformanceLabAllPass(t *testing.T) {
	rep := conform.Run()
	if rep.Summary.Failed > 0 || rep.Summary.Total < 9 {
		t.Fatalf("conformance lab failed: %+v", rep)
	}
}
