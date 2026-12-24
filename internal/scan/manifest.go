package scan

import (
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/openpqc/openpqc/internal/contracts"
)

// Manifest scanning detects cryptographic library dependencies in Go, Python, JS/TS, Rust, and Java manifests (SPEC-002).
type manifestRule struct {
	Name        string
	Family      string
	Primitive   string
	Risk        string
	Confidence  float64
	Remediation string
	Pattern     *regexp.Regexp
}

var manifestRules = []manifestRule{
	{Name: "golang.org/x/crypto", Family: "CryptoLib", Primitive: "library", Risk: contracts.RiskMedium, Confidence: 0.85,
		Remediation: "Audit usage of x/crypto (ed25519, curve25519, nacl, ssh) for PQC transition.",
		Pattern:     regexp.MustCompile(`(?i)\bgolang\.org/x/crypto\b`)},
	{Name: "cloudflare/circl", Family: "ML-KEM", Primitive: "kem", Risk: contracts.RiskHybrid, Confidence: 0.92,
		Remediation: "Keep circl updated to latest NIST FIPS 203/204 parameter sets.",
		Pattern:     regexp.MustCompile(`(?i)\bgithub\.com/cloudflare/circl\b`)},
	{Name: "filippo.io/mlkem768", Family: "ML-KEM", Primitive: "kem", Risk: contracts.RiskSafe, Confidence: 0.95,
		Remediation: "Consider standard library crypto/mlkem on Go 1.24+.",
		Pattern:     regexp.MustCompile(`(?i)\bfilippo\.io/mlkem768\b`)},
	{Name: "cryptography (Python)", Family: "CryptoLib", Primitive: "library", Risk: contracts.RiskMedium, Confidence: 0.85,
		Remediation: "Verify OpenSSL backend >= 3.5 for PQC support; audit RSA/ECDSA calls.",
		Pattern:     regexp.MustCompile(`(?i)^\s*cryptography([=<>!~\[]|$)`)},
	{Name: "pycryptodome", Family: "CryptoLib", Primitive: "library", Risk: contracts.RiskMedium, Confidence: 0.85,
		Remediation: "Audit RSA/ECC/legacy hash usage in pycryptodome.",
		Pattern:     regexp.MustCompile(`(?i)^\s*pycryptodome(x)?([=<>!~\[]|$)`)},
	{Name: "liboqs-python", Family: "ML-KEM", Primitive: "kem", Risk: contracts.RiskSafe, Confidence: 0.95,
		Remediation: "Track liboqs releases matching finalized FIPS 203/204/205.",
		Pattern:     regexp.MustCompile(`(?i)\bliboqs(-python)?\b`)},
	{Name: "node-forge", Family: "RSA", Primitive: "library", Risk: contracts.RiskHigh, Confidence: 0.88,
		Remediation: "node-forge focuses on classical RSA/PKCS; plan migration to PQC-capable WebCrypto/OpenSSL 3.5.",
		Pattern:     regexp.MustCompile(`(?i)"node-forge"\s*:`)},
	{Name: "bouncycastle", Family: "CryptoLib", Primitive: "library", Risk: contracts.RiskMedium, Confidence: 0.88,
		Remediation: "Upgrade BouncyCastle >= 1.79 for ML-KEM/ML-DSA/SLH-DSA support.",
		Pattern:     regexp.MustCompile(`(?i)(bouncycastle|bcprov-jdk)`)},
	{Name: "pqcrypto (Rust)", Family: "ML-KEM", Primitive: "kem", Risk: contracts.RiskSafe, Confidence: 0.95,
		Remediation: "Ensure pqcrypto crates track finalized NIST FIPS 203/204/205.",
		Pattern:     regexp.MustCompile(`(?i)\bpqcrypto(-kyber|-mlkem|-dilithium|-mldsa)?\b`)},
	{Name: "rustls", Family: "TLS", Primitive: "protocol", Risk: contracts.RiskHybrid, Confidence: 0.88,
		Remediation: "Enable rustls aws-lc-rs provider for X25519MLKEM768 hybrid TLS 1.3.",
		Pattern:     regexp.MustCompile(`(?i)^\s*rustls\s*=`)},
	{Name: "ring (Rust)", Family: "ECDH", Primitive: "library", Risk: contracts.RiskHigh, Confidence: 0.85,
		Remediation: "ring implements classical primitives only; evaluate aws-lc-rs for hybrid PQC.",
		Pattern:     regexp.MustCompile(`(?i)^\s*ring\s*=`)},
	{Name: "openssl (OpenSSL/C)", Family: "OpenSSL", Primitive: "library", Risk: contracts.RiskMedium, Confidence: 0.80,
		Remediation: "Verify OpenSSL >= 3.5 for native ML-KEM, ML-DSA, and SLH-DSA.",
		Pattern:     regexp.MustCompile(`(?i)\b(libssl-dev|openssl-devel|openssl@\d)\b`)},
}

func isManifestFile(base string) bool {
	switch strings.ToLower(base) {
	case "go.mod", "package.json", "requirements.txt", "pyproject.toml", "cargo.toml", "pom.xml", "build.gradle", "build.gradle.kts":
		return true
	default:
		return false
	}
}

func scanManifestContent(rel string, lines []string, owners []codeOwnerRule, idx *int) []contracts.CBOMComponent {
	var out []contracts.CBOMComponent
	owner := matchOwner(rel, owners)
	for i, line := range lines {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, "//") {
			continue
		}
		for _, r := range manifestRules {
			if !r.Pattern.MatchString(line) {
				continue
			}
			*idx++
			out = append(out, contracts.CBOMComponent{
				Type:   "library",
				BOMRef: fmt.Sprintf("lib-%04d", *idx),
				Name:   r.Name,
				CryptoProperties: &contracts.CryptoProperties{
					AssetType: "algorithm",
					AlgorithmProperties: &contracts.AlgorithmProperties{
						Primitive:              r.Primitive,
						ParameterSetIdentifier: filepath.Base(rel),
					},
				},
				Evidence: &contracts.ComponentEvid{Occurrences: []contracts.Occurrence{{Location: rel, Line: i + 1}}},
				Properties: []contracts.Property{
					{Name: "openpqc:source", Value: "manifest"},
					{Name: "openpqc:ruleId", Value: "CR-MANIFEST"},
					{Name: "openpqc:family", Value: r.Family},
					{Name: "openpqc:quantumRisk", Value: r.Risk},
					{Name: "openpqc:confidence", Value: fmt.Sprintf("%.2f", r.Confidence)},
					{Name: "openpqc:owner", Value: owner},
					{Name: "openpqc:remediation", Value: r.Remediation},
				},
			})
		}
	}
	return out
}

// CBOMDiff reports newly added and removed crypto findings between two CycloneDX CBOMs.
type CBOMDiff struct {
	Added   []string `json:"added"`
	Removed []string `json:"removed"`
	Same    int      `json:"unchanged"`
}

func DiffCBOM(baseline, current contracts.CBOM) CBOMDiff {
	key := func(c contracts.CBOMComponent) string {
		loc := ""
		if c.Evidence != nil && len(c.Evidence.Occurrences) > 0 {
			loc = c.Evidence.Occurrences[0].Location
		}
		return c.Name + "@" + loc + "[" + contracts.GetProperty(c.Properties, "openpqc:quantumRisk") + "]"
	}
	bSet := map[string]bool{}
	cSet := map[string]bool{}
	for _, c := range baseline.Components {
		bSet[key(c)] = true
	}
	for _, c := range current.Components {
		cSet[key(c)] = true
	}
	var d CBOMDiff
	for k := range cSet {
		if !bSet[k] {
			d.Added = append(d.Added, k)
		} else {
			d.Same++
		}
	}
	for k := range bSet {
		if !cSet[k] {
			d.Removed = append(d.Removed, k)
		}
	}
	sort.Strings(d.Added)
	sort.Strings(d.Removed)
	return d
}
