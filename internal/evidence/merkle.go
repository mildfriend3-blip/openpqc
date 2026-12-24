package evidence

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"

	"github.com/openpqc/openpqc/internal/contracts"
)

// Signer abstracts DSSE signing so local Ed25519, cloud KMS, HSM, or Sigstore keyless signers plug in cleanly (ADR-004).
type Signer interface {
	KeyID() string
	Sign(pae []byte) ([]byte, error)
}

type Ed25519LocalSigner struct {
	keyID string
	priv  ed25519.PrivateKey
}

func NewEd25519LocalSigner(keyID string, priv ed25519.PrivateKey) *Ed25519LocalSigner {
	return &Ed25519LocalSigner{keyID: keyID, priv: priv}
}

func (s *Ed25519LocalSigner) KeyID() string                  { return s.keyID }
func (s *Ed25519LocalSigner) Sign(pae []byte) ([]byte, error) { return ed25519.Sign(s.priv, pae), nil }

// TLogMerkleRoot computes a binary SHA-256 Merkle root over all entries in a transparency log JSONL file.
func TLogMerkleRoot(tlogPath string) (string, int, error) {
	entries, err := readTLog(tlogPath)
	if err != nil {
		return "", 0, err
	}
	if len(entries) == 0 {
		return "", 0, fmt.Errorf("transparency log is empty")
	}
	level := make([]string, len(entries))
	for i, e := range entries {
		level[i] = e.EntryHash
	}
	for len(level) > 1 {
		var next []string
		for i := 0; i < len(level); i += 2 {
			if i+1 < len(level) {
				next = append(next, contracts.SHA256Hex([]byte(level[i]+level[i+1])))
			} else {
				next = append(next, contracts.SHA256Hex([]byte(level[i]+level[i])))
			}
		}
		level = next
	}
	return level[0], len(entries), nil
}

// VerifyWithAnyTrustRoot checks a DSSE envelope against a list of trusted public roots (supports key rotation).
func VerifyWithAnyTrustRoot(envPath string, trustRootPaths []string, cbomPath, policyPath, tlogPath string) VerifyResult {
	var last VerifyResult
	for _, tr := range trustRootPaths {
		r := Verify(VerifyRequest{
			EnvelopePath:  envPath,
			TrustRootPath: tr,
			CBOMPath:      cbomPath,
			PolicyPath:    policyPath,
			TLogPath:      tlogPath,
		})
		if r.Valid {
			return r
		}
		last = r
	}
	if len(trustRootPaths) == 0 {
		return VerifyResult{Valid: false, Errors: []string{"no trust roots supplied"}}
	}
	return last
}

// LoadPublicKeyBytes decodes a trust root's base64 Ed25519 public key.
func LoadPublicKeyBytes(root contracts.TrustRoot) (ed25519.PublicKey, error) {
	b, err := base64.StdEncoding.DecodeString(root.PublicKeyB64)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid Ed25519 public key in trust root %s", root.KeyID)
	}
	return ed25519.PublicKey(b), nil
}
