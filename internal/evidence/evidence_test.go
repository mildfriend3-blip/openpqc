package evidence_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"path/filepath"
	"testing"

	"github.com/openpqc/openpqc/internal/contracts"
	"github.com/openpqc/openpqc/internal/evidence"
)

func TestCustomSignerAndExpandTrustRoots(t *testing.T) {
	dir := t.TempDir()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	keyID := "sha256:" + contracts.SHA256Hex(pub)[:16]
	rootDir := filepath.Join(dir, "roots")
	kp, err := evidence.GenerateKeyPair(rootDir, "rotated", "rotation root")
	if err != nil {
		t.Fatal(err)
	}
	_ = kp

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
