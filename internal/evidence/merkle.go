package evidence

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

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

// VerifyWithAnyTrustRootFull checks a DSSE envelope (including optional probe binding) against rotated trust roots.
func VerifyWithAnyTrustRootFull(req VerifyRequest, trustRootPaths []string) VerifyResult {
	var last VerifyResult
	for _, tr := range trustRootPaths {
		r := req
		r.TrustRootPath = tr
		res := Verify(r)
		if res.Valid {
			return res
		}
		last = res
	}
	if len(trustRootPaths) == 0 {
		return VerifyResult{Valid: false, Errors: []string{"no trust roots supplied"}}
	}
	return last
}

// ExpandTrustRoots resolves a single path, comma-separated paths, or directory of *.json trust roots.
func ExpandTrustRoots(spec string) ([]string, error) {
	if strings.TrimSpace(spec) == "" {
		return nil, fmt.Errorf("trust-root path is required")
	}
	var out []string
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		fi, err := os.Stat(part)
		if err != nil {
			return nil, err
		}
		if fi.IsDir() {
			entries, err := os.ReadDir(part)
			if err != nil {
				return nil, err
			}
			for _, e := range entries {
				if !e.IsDir() && strings.HasSuffix(strings.ToLower(e.Name()), ".json") && !strings.HasSuffix(strings.ToLower(e.Name()), ".private.json") {
					out = append(out, filepath.Join(part, e.Name()))
				}
			}
		} else {
			out = append(out, part)
		}
	}
	sort.Strings(out)
	if len(out) == 0 {
		return nil, fmt.Errorf("no trust root files found in %q", spec)
	}
	return out, nil
}

// VerifyRawEnvelopeWithTrustRoots verifies raw DSSE envelope JSON bytes against one or more trust root files (used by K8s webhook).
func VerifyRawEnvelopeWithTrustRoots(envJSON []byte, trustRootPaths []string) (VerifyResult, contracts.InTotoStatement) {
	if len(trustRootPaths) == 0 {
		return VerifyResult{Valid: false, Errors: []string{"no trust roots supplied"}}, contracts.InTotoStatement{}
	}
	var env contracts.DSSEEnvelope
	if err := json.Unmarshal(envJSON, &env); err != nil {
		return VerifyResult{Valid: false, Errors: []string{"invalid DSSE envelope JSON: " + err.Error()}}, contracts.InTotoStatement{}
	}
	if env.PayloadType != contracts.DSSEPayloadType {
		return VerifyResult{Valid: false, Errors: []string{"unexpected payloadType: " + env.PayloadType}}, contracts.InTotoStatement{}
	}
	payload, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return VerifyResult{Valid: false, Errors: []string{"invalid DSSE base64 payload"}}, contracts.InTotoStatement{}
	}
	var stmt contracts.InTotoStatement
	if err := json.Unmarshal(payload, &stmt); err != nil || stmt.Type != contracts.InTotoStatementV1 || stmt.PredicateType != contracts.PredicateTypeV1 {
		return VerifyResult{Valid: false, Errors: []string{"invalid in-toto v1 statement"}}, contracts.InTotoStatement{}
	}
	now := time.Now().UTC()
	for _, w := range stmt.Predicate.Waivers {
		exp, err := parseExpiry(w.ExpiresAt)
		if err != nil || now.After(exp) {
			return VerifyResult{Valid: false, Errors: []string{fmt.Sprintf("expired waiver %q", w.ID)}}, stmt
		}
	}
	pae := contracts.FormatDSSEPAE(env.PayloadType, payload)
	for _, tr := range trustRootPaths {
		var root contracts.TrustRoot
		if err := contracts.ReadJSONFile(tr, &root); err != nil {
			continue
		}
		pub, err := LoadPublicKeyBytes(root)
		if err != nil {
			continue
		}
		for _, s := range env.Signatures {
			if s.KeyID != root.KeyID {
				continue
			}
			sigBytes, err := base64.StdEncoding.DecodeString(s.Sig)
			if err == nil && len(sigBytes) == ed25519.SignatureSize && ed25519.Verify(pub, pae, sigBytes) {
				return VerifyResult{
					Valid:    true,
					KeyID:    s.KeyID,
					Profile:  stmt.Predicate.PolicyProfile,
					Decision: stmt.Predicate.Decision,
					Checks:   []string{"dsse-signature:ok", "in-toto-schema:ok", "waiver-validity:ok"},
				}, stmt
			}
		}
	}
	return VerifyResult{Valid: false, Errors: []string{"no matching trusted signature verified"}}, stmt
}

// LoadPublicKeyBytes decodes a trust root's base64 Ed25519 public key.
func LoadPublicKeyBytes(root contracts.TrustRoot) (ed25519.PublicKey, error) {
	b, err := base64.StdEncoding.DecodeString(root.PublicKeyB64)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid Ed25519 public key in trust root %s", root.KeyID)
	}
	return ed25519.PublicKey(b), nil
}
