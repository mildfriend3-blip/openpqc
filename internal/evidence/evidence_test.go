package evidence_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/openpqc/openpqc/internal/contracts"
	"github.com/openpqc/openpqc/internal/evidence"
)

func TestCustomSignerAndExpandTrustRoots(t *testing.T) {
	dir := t.TempDir()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	keyID := "sha256:" + contracts.SHA256Hex(pub)[:16]
	rootDir := filepath.Join(dir, "roots")
	_, err := evidence.GenerateKeyPair(rootDir, "rotated", "rotation root")
	if err != nil {
		t.Fatal(err)
	}

	cbomPath := filepath.Join(dir, "cbom.json")
	polPath := filepath.Join(dir, "policy.json")
	_ = contracts.WriteJSONFile(cbomPath, contracts.CBOM{BOMFormat: "CycloneDX", SpecVersion: "1.6", Version: 1})
	_ = contracts.WriteJSONFile(polPath, contracts.PolicyOutput{PolicyVersion: "2026.1", Profile: "nist-ir-8547", Decision: "pass"})

	signer := evidence.NewEd25519LocalSigner(keyID, priv)
	env, _, err := evidence.SignWithSigner(evidence.SignRequest{
		ArtifactName: "custom-kms-svc", CBOMPath: cbomPath, PolicyPath: polPath,
	}, signer)
	if err != nil || len(env.Signatures) != 1 || env.Signatures[0].KeyID != keyID {
		t.Fatalf("SignWithSigner failed: err=%v env=%+v", err, env)
	}

	roots, err := evidence.ExpandTrustRoots(rootDir)
	if err != nil || len(roots) != 1 {
		t.Fatalf("ExpandTrustRoots(dir) failed: roots=%v err=%v", roots, err)
	}
}

// Helper subprocess entrypoint triggered when OPENPQC_TEST_SIGNER_KEY and OPENPQC_TEST_SIGNER_CMD are set.
func TestHelperSubprocessSigner(t *testing.T) {
	rawPrivB64 := os.Getenv("OPENPQC_TEST_SIGNER_KEY")
	cmdName := os.Getenv("OPENPQC_TEST_SIGNER_CMD")
	if rawPrivB64 == "" || cmdName == "" {
		return
	}
	privBytes, err := base64.StdEncoding.DecodeString(rawPrivB64)
	if err != nil {
		t.Fatal(err)
	}
	priv := ed25519.PrivateKey(privBytes)
	pub := priv.Public().(ed25519.PublicKey)
	keyID := "sha256:" + contracts.SHA256Hex(pub)[:16]

	switch cmdName {
	case "--capabilities":
		_ = json.NewEncoder(os.Stdout).Encode(contracts.SignerCapabilities{
			ProtocolVersion: contracts.SignerProtocolV1,
			Name:            "test-kms-signer",
			Version:         "1.1.0",
			KeyID:           keyID,
			Algorithm:       "Ed25519",
		})
		os.Exit(0)
	case "sign":
		var req contracts.SignerSignRequest
		_ = json.NewDecoder(os.Stdin).Decode(&req)
		pae, _ := base64.StdEncoding.DecodeString(req.PAEBase64)
		sig := ed25519.Sign(priv, pae)
		_ = json.NewEncoder(os.Stdout).Encode(contracts.SignerSignResponse{
			KeyID:     keyID,
			SigBase64: base64.StdEncoding.EncodeToString(sig),
		})
		os.Exit(0)
	}
}

func TestSubprocessSignerProtocolEndToEnd(t *testing.T) {
	dir := t.TempDir()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	keyID := "sha256:" + contracts.SHA256Hex(pub)[:16]
	trustPath := filepath.Join(dir, "kms.trustroot.json")
	_ = contracts.WriteJSONFile(trustPath, contracts.TrustRoot{
		SchemaVersion: contracts.SchemaVersion,
		KeyID:         keyID,
		Algorithm:     "Ed25519",
		PublicKeyB64:  base64.StdEncoding.EncodeToString(pub),
		CreatedAt:     contracts.NowRFC3339(),
	})

	// Build a small wrapper script invoking this test binary's helper cleanly across OSes.
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	wrapperPath := filepath.Join(dir, "kms-signer.cmd")
	privB64 := base64.StdEncoding.EncodeToString(priv)
	script := fmt.Sprintf("@echo off\r\nset OPENPQC_TEST_SIGNER_KEY=%s\r\nset OPENPQC_TEST_SIGNER_CMD=%%~1\r\n\"%s\" -test.run=^TestHelperSubprocessSigner$\r\n", privB64, exe)
	if os.PathSeparator == '/' {
		wrapperPath = filepath.Join(dir, "kms-signer.sh")
		script = fmt.Sprintf("#!/bin/sh\nOPENPQC_TEST_SIGNER_KEY=%q OPENPQC_TEST_SIGNER_CMD=\"$1\" exec %q -test.run='^TestHelperSubprocessSigner$'\n", privB64, exe)
	}
	if err := os.WriteFile(wrapperPath, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	subSigner, err := evidence.NewSubprocessSigner(wrapperPath, 5*time.Second)
	if err != nil {
		t.Fatalf("NewSubprocessSigner: %v", err)
	}
	cbomPath := filepath.Join(dir, "cbom.json")
	polPath := filepath.Join(dir, "policy.json")
	_ = contracts.WriteJSONFile(cbomPath, contracts.CBOM{BOMFormat: "CycloneDX", SpecVersion: "1.6", Version: 1})
	_ = contracts.WriteJSONFile(polPath, contracts.PolicyOutput{PolicyVersion: "2026.1", Profile: "nist-ir-8547", Decision: "pass"})

	env, _, err := evidence.SignWithSigner(evidence.SignRequest{
		ArtifactName: "kms-plugin-app", CBOMPath: cbomPath, PolicyPath: polPath,
	}, subSigner)
	if err != nil {
		t.Fatalf("SignWithSigner(SubprocessSigner): %v", err)
	}
	envPath := filepath.Join(dir, "evidence.dsse.json")
	_ = contracts.WriteJSONFile(envPath, env)

	vr := evidence.Verify(evidence.VerifyRequest{
		EnvelopePath: envPath, TrustRootPath: trustPath, CBOMPath: cbomPath, PolicyPath: polPath,
	})
	if !vr.Valid {
		t.Fatalf("expected subprocess signed evidence to verify: %v", vr.Errors)
	}
}
