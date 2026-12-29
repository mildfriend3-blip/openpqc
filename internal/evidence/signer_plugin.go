package evidence

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/openpqc/openpqc/internal/contracts"
)

// SubprocessSigner delegates DSSE PAE signing to an isolated external binary implementing openpqc.signer/v1
// (e.g., cloud KMS, PKCS#11 HSM, YubiKey, or Sigstore OIDC keyless signer) without adding SDK bloat.
type SubprocessSigner struct {
	binPath string
	timeout time.Duration
	caps    contracts.SignerCapabilities
}

// NewSubprocessSigner probes binaryPath via --capabilities and returns a verified Signer.
func NewSubprocessSigner(binaryPath string, timeout time.Duration) (*SubprocessSigner, error) {
	if strings.TrimSpace(binaryPath) == "" {
		return nil, fmt.Errorf("signer binary path is required")
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	out, err := exec.CommandContext(ctx, binaryPath, "--capabilities").Output()
	if err != nil {
		return nil, fmt.Errorf("signer %q --capabilities failed: %w", binaryPath, err)
	}
	var caps contracts.SignerCapabilities
	if err := json.Unmarshal(out, &caps); err != nil {
		return nil, fmt.Errorf("invalid signer capabilities JSON: %w", err)
	}
	if caps.ProtocolVersion != contracts.SignerProtocolV1 {
		return nil, fmt.Errorf("unsupported signer protocol %q (want %s)", caps.ProtocolVersion, contracts.SignerProtocolV1)
	}
	if strings.TrimSpace(caps.KeyID) == "" {
		return nil, fmt.Errorf("signer capabilities missing keyid")
	}
	return &SubprocessSigner{binPath: binaryPath, timeout: timeout, caps: caps}, nil
}

func (s *SubprocessSigner) KeyID() string { return s.caps.KeyID }

func (s *SubprocessSigner) Sign(pae []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), s.timeout)
	defer cancel()

	reqBytes, err := json.Marshal(contracts.SignerSignRequest{
		ProtocolVersion: contracts.SignerProtocolV1,
		KeyID:           s.caps.KeyID,
		PAEBase64:       base64.StdEncoding.EncodeToString(pae),
	})
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, s.binPath, "sign")
	cmd.Stdin = bytes.NewReader(reqBytes)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("signer %q sign failed: %w (%s)", s.binPath, err, strings.TrimSpace(stderr.String()))
	}
	var resp contracts.SignerSignResponse
	if err := json.Unmarshal(out, &resp); err != nil {
		return nil, fmt.Errorf("invalid signer response JSON: %w", err)
	}
	if resp.KeyID != "" && resp.KeyID != s.caps.KeyID {
		return nil, fmt.Errorf("signer keyid mismatch: caps=%q resp=%q", s.caps.KeyID, resp.KeyID)
	}
	sig, err := base64.StdEncoding.DecodeString(resp.SigBase64)
	if err != nil || len(sig) == 0 {
		return nil, fmt.Errorf("invalid base64 signature from signer")
	}
	return sig, nil
}
