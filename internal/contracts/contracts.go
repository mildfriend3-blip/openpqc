package contracts

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const (
	SchemaVersion      = "1.0.0"
	ToolVersion        = "1.1.0"
	AdapterProtocolV1  = "openpqc.adapter/v1"
	SignerProtocolV1   = "openpqc.signer/v1"
	PredicateTypeV1    = "https://openpqc.dev/attestation/migration-evidence/v1"
	DSSEPayloadType    = "application/vnd.in-toto+json"
	InTotoStatementV1  = "https://in-toto.io/Statement/v1"
	CycloneDXFormat    = "CycloneDX"
	CycloneDXSpecVer   = "1.6"
)

// Exit codes specified by OpenPQC SPEC-003.
const (
	ExitPass             = 0
	ExitToolError        = 1
	ExitPolicyViolation  = 2
	ExitEvidenceFailure  = 3
	ExitInvalidInput     = 4
	ExitTargetUnavail    = 5
)

// QuantumRisk classifies an asset's exposure to quantum attacks.
const (
	RiskCritical  = "critical"  // Broken classically (MD5, SHA-1, RC4, DES, RSA-1024)
	RiskHigh      = "high"      // Shor-vulnerable asymmetric crypto (RSA-2048/3072/4096, ECDSA, ECDH, DSA, DH)
	RiskMedium    = "medium"    // Grover-weakened symmetric/hash (AES-128, SHA-224) or classical-only TLS
	RiskHybrid    = "hybrid"    // Hybrid PQC+classical (X25519MLKEM768, etc.)
	RiskSafe      = "safe"      // PQC or quantum-resistant symmetric/hash (ML-KEM, ML-DSA, SLH-DSA, AES-256, SHA-384/512, SHA3)
	RiskUnknown   = "unknown"
)

// CBOM is a standards-compliant CycloneDX 1.6 Cryptography Bill of Materials.
type CBOM struct {
	BOMFormat    string         `json:"bomFormat"`
	SpecVersion  string         `json:"specVersion"`
	SerialNumber string         `json:"serialNumber,omitempty"`
	Version      int            `json:"version"`
	Metadata     CBOMMetadata   `json:"metadata"`
	Components   []CBOMComponent `json:"components"`
	Dependencies []CBOMDep      `json:"dependencies,omitempty"`
}

type CBOMMetadata struct {
	Timestamp  string     `json:"timestamp"`
	Tools      CBOMTools  `json:"tools"`
	Properties []Property `json:"properties,omitempty"`
}

type CBOMTools struct {
	Components []CBOMToolComponent `json:"components"`
}

type CBOMToolComponent struct {
	Type    string `json:"type"`
	Author  string `json:"author,omitempty"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

type CBOMComponent struct {
	Type             string            `json:"type"`
	BOMRef           string            `json:"bom-ref"`
	Name             string            `json:"name"`
	Version          string            `json:"version,omitempty"`
	Description      string            `json:"description,omitempty"`
	CryptoProperties *CryptoProperties `json:"cryptoProperties,omitempty"`
	Evidence         *ComponentEvid    `json:"evidence,omitempty"`
	Properties       []Property        `json:"properties,omitempty"`
}

type CryptoProperties struct {
	AssetType           string               `json:"assetType"`
	AlgorithmProperties *AlgorithmProperties `json:"algorithmProperties,omitempty"`
	CertificateProps    *CertificateProps    `json:"certificateProperties,omitempty"`
	ProtocolProperties  *ProtocolProperties  `json:"protocolProperties,omitempty"`
	OID                 string               `json:"oid,omitempty"`
}

type AlgorithmProperties struct {
	Primitive              string `json:"primitive,omitempty"`
	ParameterSetIdentifier string `json:"parameterSetIdentifier,omitempty"`
	Curve                  string `json:"curve,omitempty"`
	ExecutionEnvironment   string `json:"executionEnvironment,omitempty"`
	ClassicalSecurityLevel int    `json:"classicalSecurityLevel,omitempty"`
	NistQuantumSecurityLvl int    `json:"nistQuantumSecurityLevel"`
}

type CertificateProps struct {
	SubjectName          string `json:"subjectName,omitempty"`
	IssuerName           string `json:"issuerName,omitempty"`
	NotValidBefore       string `json:"notValidBefore,omitempty"`
	NotValidAfter        string `json:"notValidAfter,omitempty"`
	SignatureAlgorithm   string `json:"signatureAlgorithmRef,omitempty"`
	SubjectPublicKeyAlgo string `json:"subjectPublicKeyAlgorithm,omitempty"`
	KeySizeBits          int    `json:"keySizeBits,omitempty"`
	FingerprintSHA256    string `json:"fingerprintSha256,omitempty"`
}

type ProtocolProperties struct {
	Type         string   `json:"type,omitempty"`
	Version      string   `json:"version,omitempty"`
	CipherSuites []string `json:"cipherSuites,omitempty"`
}

type ComponentEvid struct {
	Occurrences []Occurrence `json:"occurrences,omitempty"`
}

type Occurrence struct {
	Location string `json:"location"`
	Line     int    `json:"line,omitempty"`
	Symbol   string `json:"symbol,omitempty"`
}

type CBOMDep struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn,omitempty"`
}

type Property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// GetProperty returns the value of a property by name, or "".
func GetProperty(props []Property, name string) string {
	for _, p := range props {
		if p.Name == name {
			return p.Value
		}
	}
	return ""
}

// Adapter protocol types (openpqc.adapter/v1).
type AdapterCapabilities struct {
	ProtocolVersion string   `json:"protocolVersion"`
	Name            string   `json:"name"`
	Version         string   `json:"version"`
	Capabilities    []string `json:"capabilities"`
}

type AdapterResponse struct {
	ProtocolVersion string           `json:"protocolVersion"`
	Adapter         AdapterInfo      `json:"adapter"`
	Findings        []AdapterFinding `json:"findings"`
}

type AdapterInfo struct {
	Name         string   `json:"name"`
	Version      string   `json:"version"`
	Capabilities []string `json:"capabilities,omitempty"`
}

type AdapterFinding struct {
	ID          string  `json:"id"`
	Algorithm   string  `json:"algorithm"`
	Family      string  `json:"family"`
	KeySize     int     `json:"keySize,omitempty"`
	Primitive   string  `json:"primitive,omitempty"`
	Location    string  `json:"location"`
	Line        int     `json:"line,omitempty"`
	Confidence  float64 `json:"confidence"`
	QuantumRisk string  `json:"quantumRisk"`
	Remediation string  `json:"remediation,omitempty"`
	Source      string  `json:"source,omitempty"`
}

// Probe types.
type ProbeReport struct {
	SchemaVersion string        `json:"schemaVersion"`
	Timestamp     string        `json:"timestamp"`
	Results       []ProbeResult `json:"results"`
	Drift         []DriftItem   `json:"drift,omitempty"`
}

type ProbeResult struct {
	Target              string   `json:"target"`
	Protocol            string   `json:"protocol"` // tls, ssh
	Reachable           bool     `json:"reachable"`
	Error               string   `json:"error,omitempty"`
	TLSVersion          string   `json:"tlsVersion,omitempty"`
	CipherSuite         string   `json:"cipherSuite,omitempty"`
	NegotiatedGroup     string   `json:"negotiatedGroup,omitempty"`
	SupportedGroups     []string `json:"supportedGroups,omitempty"`
	PQCHybridSupported  bool     `json:"pqcHybridSupported"`
	ClassicalFallback   bool     `json:"classicalFallback"`
	DowngradeRisk       bool     `json:"downgradeRisk"`
	CertSubject         string   `json:"certSubject,omitempty"`
	CertSigAlgorithm    string   `json:"certSigAlgorithm,omitempty"`
	CertKeyAlgo         string   `json:"certKeyAlgo,omitempty"`
	CertKeySize         int      `json:"certKeySize,omitempty"`
	CertNotAfter        string   `json:"certNotAfter,omitempty"`
	CertWarning         string   `json:"certWarning,omitempty"`
	SSHBanner           string   `json:"sshBanner,omitempty"`
	SSHKexAlgorithms    []string `json:"sshKexAlgorithms,omitempty"`
	SSHHostKeyAlgos     []string `json:"sshHostKeyAlgos,omitempty"`
	QuantumRisk         string   `json:"quantumRisk"`
	LatencyMs           int64    `json:"latencyMs"`
	Remediation         string   `json:"remediation,omitempty"`
}

type DriftItem struct {
	Target   string `json:"target"`
	Field    string `json:"field"`
	Baseline string `json:"baseline"`
	Current  string `json:"current"`
	Severity string `json:"severity"`
}

// Policy types.
type AssetContext struct {
	Criticality     string `json:"criticality"`     // low, medium, high, critical
	Exposure        string `json:"exposure"`        // internal, partner, internet
	DataSensitivity string `json:"dataSensitivity"` // public, internal, confidential, regulated, classified
	RetentionYears  int    `json:"retentionYears"`
}

type Waiver struct {
	ID            string `json:"id"`
	Algorithm     string `json:"algorithm,omitempty"`
	Location      string `json:"location,omitempty"`
	RuleID        string `json:"ruleId,omitempty"`
	Owner         string `json:"owner"`
	Justification string `json:"justification"`
	ExpiresAt     string `json:"expiresAt"` // RFC3339 or YYYY-MM-DD
	ApprovedBy    string `json:"approvedBy,omitempty"`
}

type PolicyInput struct {
	SchemaVersion string       `json:"schemaVersion"`
	Profile       string       `json:"profile"`
	AssetContext  AssetContext `json:"assetContext"`
	CBOM          CBOM         `json:"cbom"`
	ProbeReport   *ProbeReport `json:"probeReport,omitempty"`
	Waivers       []Waiver     `json:"waivers,omitempty"`
}

type PolicyFinding struct {
	RuleID       string  `json:"ruleId"`
	Severity     string  `json:"severity"` // error, warning, info
	BOMRef       string  `json:"bomRef,omitempty"`
	Algorithm    string  `json:"algorithm"`
	Location     string  `json:"location"`
	Line         int     `json:"line,omitempty"`
	Owner        string  `json:"owner,omitempty"`
	QuantumRisk  string  `json:"quantumRisk"`
	Message      string  `json:"message"`
	Remediation  string  `json:"remediation"`
	Deadline     string  `json:"deadline,omitempty"`
	Waived       bool    `json:"waived"`
	WaiverID     string  `json:"waiverId,omitempty"`
	RiskPoints   float64 `json:"riskPoints"`
	StandardRef  string  `json:"standardRef,omitempty"`
}

type MigrationStep struct {
	Priority    int    `json:"priority"`
	Algorithm   string `json:"algorithm"`
	Count       int    `json:"count"`
	Severity    string `json:"severity"`
	Deadline    string `json:"deadline"`
	Action      string `json:"action"`
	Locations   []string `json:"locations,omitempty"`
	Blocker     string `json:"blocker,omitempty"`
}

type RejectedWaiver struct {
	ID     string `json:"id"`
	Reason string `json:"reason"`
}

type PolicyOutput struct {
	SchemaVersion   string           `json:"schemaVersion"`
	PolicyVersion   string           `json:"policyVersion"`
	PolicyHash      string           `json:"policyHash"`
	CBOMHash        string           `json:"cbomHash"`
	ProbeHash       string           `json:"probeHash,omitempty"`
	Profile         string           `json:"profile"`
	Decision        string           `json:"decision"` // pass, fail, waived
	RiskScore       float64          `json:"riskScore"`
	Summary         PolicySummary    `json:"summary"`
	Findings        []PolicyFinding  `json:"findings"`
	RequiredActions []string         `json:"requiredActions"`
	MigrationPlan   []MigrationStep  `json:"migrationPlan"`
	AppliedWaivers  []Waiver         `json:"appliedWaivers,omitempty"`
	RejectedWaivers []RejectedWaiver `json:"rejectedWaivers,omitempty"`
	Timestamp       string           `json:"timestamp"`
}

type PolicySummary struct {
	TotalFindings  int `json:"totalFindings"`
	BlockingErrors int `json:"blockingErrors"`
	Warnings       int `json:"warnings"`
	WaivedCount    int `json:"waivedCount"`
	PQCSafeCount   int `json:"pqcSafeCount"`
	HybridCount    int `json:"hybridCount"`
}

// Evidence types (DSSE v1 + in-toto v1 + Transparency Log).
type DSSEEnvelope struct {
	PayloadType string          `json:"payloadType"`
	Payload     string          `json:"payload"` // base64
	Signatures  []DSSESignature `json:"signatures"`
}

type DSSESignature struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"` // base64
}

type InTotoStatement struct {
	Type          string                 `json:"_type"`
	Subject       []InTotoSubject        `json:"subject"`
	PredicateType string                 `json:"predicateType"`
	Predicate     MigrationEvidencePred  `json:"predicate"`
}

type InTotoSubject struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

type MigrationEvidencePred struct {
	SchemaVersion   string        `json:"schemaVersion"`
	Timestamp       string        `json:"timestamp"`
	BuilderID       string        `json:"builderId"`
	CBOMHash        string        `json:"cbomHash"`
	PolicyVersion   string        `json:"policyVersion"`
	PolicyProfile   string        `json:"policyProfile"`
	PolicyHash      string        `json:"policyHash"`
	ProbeHash       string        `json:"probeHash,omitempty"`
	Decision        string        `json:"decision"`
	RiskScore       float64       `json:"riskScore"`
	BlockingErrors  int           `json:"blockingErrors"`
	Waivers         []Waiver      `json:"waivers,omitempty"`
	Approvals       []string      `json:"approvals,omitempty"`
	EvidenceGraph   EvidenceGraph `json:"evidenceGraph"`
}

type EvidenceGraph struct {
	Nodes []EvidenceNode `json:"nodes"`
	Edges []EvidenceEdge `json:"edges"`
}

type EvidenceNode struct {
	ID     string `json:"id"`
	Kind   string `json:"kind"` // artifact, cbom, policy, probe, waiver, approval, attestation
	Digest string `json:"digest,omitempty"`
	Label  string `json:"label"`
}

type EvidenceEdge struct {
	From     string `json:"from"`
	To       string `json:"to"`
	Relation string `json:"relation"`
}

type TrustRoot struct {
	SchemaVersion string `json:"schemaVersion"`
	KeyID         string `json:"keyid"`
	Algorithm     string `json:"algorithm"` // Ed25519
	PublicKeyB64  string `json:"publicKey"` // base64 raw 32-byte ed25519 pubkey
	CreatedAt     string `json:"createdAt"`
	Description   string `json:"description,omitempty"`
}

// External signer protocol types (openpqc.signer/v1) for KMS / HSM / keyless providers.
type SignerCapabilities struct {
	ProtocolVersion string   `json:"protocolVersion"`
	Name            string   `json:"name"`
	Version         string   `json:"version"`
	KeyID           string   `json:"keyid"`
	Algorithm       string   `json:"algorithm"`
	Capabilities    []string `json:"capabilities,omitempty"`
}

type SignerSignRequest struct {
	ProtocolVersion string `json:"protocolVersion"`
	KeyID           string `json:"keyid"`
	PAEBase64       string `json:"paeBase64"`
}

type SignerSignResponse struct {
	KeyID     string `json:"keyid"`
	SigBase64 string `json:"sigBase64"`
}

type TLogEntry struct {
	Index          int    `json:"index"`
	Timestamp      string `json:"timestamp"`
	EnvelopeSHA256 string `json:"envelopeSha256"`
	SubjectDigest  string `json:"subjectDigest"`
	KeyID          string `json:"keyid"`
	PrevEntryHash  string `json:"prevEntryHash"`
	EntryHash      string `json:"entryHash"`
}

// Conformance & Benchmark report types.
type ConformanceReport struct {
	SchemaVersion string             `json:"schemaVersion"`
	Timestamp     string             `json:"timestamp"`
	Runtime       string             `json:"runtime"`
	Summary       ConformanceSummary `json:"summary"`
	Tests         []ConformanceTest  `json:"tests"`
}

type ConformanceSummary struct {
	Total  int `json:"total"`
	Passed int `json:"passed"`
	Failed int `json:"failed"`
}

type ConformanceTest struct {
	ID        string `json:"id"`
	Suite     string `json:"suite"`    // mlkem, tls-hybrid, dsse-negative, policy-negative
	Category  string `json:"category"` // interop, positive, negative
	Name      string `json:"name"`
	Passed    bool   `json:"passed"`
	Detail    string `json:"detail"`
	Duration  string `json:"duration"`
}

type BenchReport struct {
	SchemaVersion string       `json:"schemaVersion"`
	Timestamp     string       `json:"timestamp"`
	CorpusPath    string       `json:"corpusPath"`
	Metrics       BenchMetrics `json:"metrics"`
	Cases         []BenchCase  `json:"cases"`
}

type BenchMetrics struct {
	GroundTruthItems    int     `json:"groundTruthItems"`
	DetectedItems       int     `json:"detectedItems"`
	TruePositives       int     `json:"truePositives"`
	FalsePositives      int     `json:"falsePositives"`
	FalseNegatives      int     `json:"falseNegatives"`
	Precision           float64 `json:"precision"`
	Recall              float64 `json:"recall"`
	F1                  float64 `json:"f1"`
	FalsePositiveRate   float64 `json:"falsePositiveRate"`
	ScanDurationMs      int64   `json:"scanDurationMs"`
	PolicyDurationMs    int64   `json:"policyDurationMs"`
	VerifyDurationMs    int64   `json:"verifyDurationMs"`
	DowngradeDetected   bool    `json:"downgradeDetected"`
	TamperRejectedCount int     `json:"tamperRejectedCount"`
	TamperTotalCount    int     `json:"tamperTotalCount"`
}

type BenchCase struct {
	Location  string `json:"location"`
	Algorithm string `json:"algorithm"`
	Status    string `json:"status"` // tp, fp, fn
}

// PortfolioReport aggregates policy evaluations across multiple repositories or services (organizational / CISO / CERT scale).
type PortfolioReport struct {
	SchemaVersion     string             `json:"schemaVersion"`
	Timestamp         string             `json:"timestamp"`
	ServiceCount      int                `json:"serviceCount"`
	PassCount         int                `json:"passCount"`
	WaivedCount       int                `json:"waivedCount"`
	FailCount         int                `json:"failCount"`
	AverageRiskScore  float64            `json:"averageRiskScore"`
	MaxRiskScore      float64            `json:"maxRiskScore"`
	TotalFindings     int                `json:"totalFindings"`
	TotalBlocking     int                `json:"totalBlocking"`
	TotalWarnings     int                `json:"totalWarnings"`
	TotalWaived       int                `json:"totalWaived"`
	TotalPQCSafe      int                `json:"totalPqcSafe"`
	TotalHybrid       int                `json:"totalHybrid"`
	ReadinessPercent  float64            `json:"readinessPercent"`
	Services          []PortfolioService `json:"services"`
	ExpiringWaivers   []ExpiringWaiver   `json:"expiringWaivers,omitempty"`
	TopActions        []string           `json:"topActions,omitempty"`
}

type PortfolioService struct {
	Service        string  `json:"service"`
	Path           string  `json:"path"`
	Profile        string  `json:"profile"`
	Decision       string  `json:"decision"`
	RiskScore      float64 `json:"riskScore"`
	BlockingErrors int     `json:"blockingErrors"`
	Warnings       int     `json:"warnings"`
	WaivedCount    int     `json:"waivedCount"`
	PQCSafeCount   int     `json:"pqcSafeCount"`
	HybridCount    int     `json:"hybridCount"`
	Timestamp      string  `json:"timestamp"`
}

type ExpiringWaiver struct {
	Service   string `json:"service"`
	WaiverID  string `json:"waiverId"`
	Owner     string `json:"owner"`
	ExpiresAt string `json:"expiresAt"`
	DaysLeft  int    `json:"daysLeft"`
}

// Helpers.
func NowRFC3339() string {
	return time.Now().UTC().Format(time.RFC3339)
}

func SHA256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func SHA256File(path string) (string, []byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", nil, err
	}
	return SHA256Hex(b), b, nil
}

func WriteJSONFile(path string, v any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	return os.WriteFile(path, b, 0o644)
}

func ReadJSONFile(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func FormatDSSEPAE(payloadType string, payload []byte) []byte {
	return []byte(fmt.Sprintf("DSSEv1 %d %s %d %s", len(payloadType), payloadType, len(payload), string(payload)))
}
