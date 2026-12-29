package evidence

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/openpqc/openpqc/internal/contracts"
)

type KeyPairFiles struct {
	PrivateKeyPath string
	TrustRootPath  string
	KeyID          string
}

type PrivateKeyFile struct {
	SchemaVersion string `json:"schemaVersion"`
	KeyID         string `json:"keyid"`
	Algorithm     string `json:"algorithm"`
	PrivateKeyB64 string `json:"privateKey"`
	CreatedAt     string `json:"createdAt"`
}

// GenerateKeyPair generates an offline Ed25519 signing keypair and public trust root.
func GenerateKeyPair(outDir, name, description string) (KeyPairFiles, error) {
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return KeyPairFiles{}, err
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return KeyPairFiles{}, err
	}
	keyID := "sha256:" + contracts.SHA256Hex(pub)[:16]
	now := contracts.NowRFC3339()

	privFile := PrivateKeyFile{
		SchemaVersion: contracts.SchemaVersion,
		KeyID:         keyID,
		Algorithm:     "Ed25519",
		PrivateKeyB64: base64.StdEncoding.EncodeToString(priv),
		CreatedAt:     now,
	}
	root := contracts.TrustRoot{
		SchemaVersion: contracts.SchemaVersion,
		KeyID:         keyID,
		Algorithm:     "Ed25519",
		PublicKeyB64:  base64.StdEncoding.EncodeToString(pub),
		CreatedAt:     now,
		Description:   description,
	}
	privPath := filepath.Join(outDir, name+".private.json")
	rootPath := filepath.Join(outDir, name+".trustroot.json")
	pb, _ := json.MarshalIndent(privFile, "", "  ")
	if err := os.WriteFile(privPath, append(pb, '\n'), 0o600); err != nil {
		return KeyPairFiles{}, err
	}
	if err := contracts.WriteJSONFile(rootPath, root); err != nil {
		return KeyPairFiles{}, err
	}
	return KeyPairFiles{PrivateKeyPath: privPath, TrustRootPath: rootPath, KeyID: keyID}, nil
}

type SignRequest struct {
	ArtifactName   string
	CBOMPath       string
	PolicyPath     string
	ProbePath      string
	PrivateKeyPath string
	Approvals      []string
	BuilderID      string
	TLogPath       string
}

// Sign builds an in-toto v1 statement with migration-evidence/v1 predicate, wraps it in DSSE v1, signs with Ed25519, and optionally appends to a local hash-chained transparency log.
func Sign(req SignRequest) (contracts.DSSEEnvelope, contracts.InTotoStatement, error) {
	var privFile PrivateKeyFile
	if err := contracts.ReadJSONFile(req.PrivateKeyPath, &privFile); err != nil {
		return contracts.DSSEEnvelope{}, contracts.InTotoStatement{}, fmt.Errorf("read private key: %w", err)
	}
	privBytes, err := base64.StdEncoding.DecodeString(privFile.PrivateKeyB64)
	if err != nil || len(privBytes) != ed25519.PrivateKeySize {
		return contracts.DSSEEnvelope{}, contracts.InTotoStatement{}, fmt.Errorf("invalid Ed25519 private key")
	}
	signer := NewEd25519LocalSigner(privFile.KeyID, ed25519.PrivateKey(privBytes))
	return SignWithSigner(req, signer)
}

// SignWithSigner builds and signs an in-toto v1 DSSE envelope using any Signer (local Ed25519, KMS, HSM, or keyless).
func SignWithSigner(req SignRequest, signer Signer) (contracts.DSSEEnvelope, contracts.InTotoStatement, error) {
	if signer == nil {
		return contracts.DSSEEnvelope{}, contracts.InTotoStatement{}, fmt.Errorf("signer is required")
	}

	cbomHash, _, err := contracts.SHA256File(req.CBOMPath)
	if err != nil {
		return contracts.DSSEEnvelope{}, contracts.InTotoStatement{}, fmt.Errorf("read CBOM: %w", err)
	}
	var policyOut contracts.PolicyOutput
	policyFileHash, _, err := contracts.SHA256File(req.PolicyPath)
	if err != nil {
		return contracts.DSSEEnvelope{}, contracts.InTotoStatement{}, fmt.Errorf("read policy output: %w", err)
	}
	if err := contracts.ReadJSONFile(req.PolicyPath, &policyOut); err != nil {
		return contracts.DSSEEnvelope{}, contracts.InTotoStatement{}, fmt.Errorf("parse policy output: %w", err)
	}

	probeHash := ""
	if req.ProbePath != "" {
		ph, _, err := contracts.SHA256File(req.ProbePath)
		if err != nil {
			return contracts.DSSEEnvelope{}, contracts.InTotoStatement{}, fmt.Errorf("read probe report: %w", err)
		}
		probeHash = ph
	}

	if req.ArtifactName == "" {
		req.ArtifactName = filepath.Base(filepath.Dir(req.CBOMPath))
	}
	if req.BuilderID == "" {
		req.BuilderID = "https://openpqc.dev/builder/local@v" + contracts.ToolVersion
	}

	// Build evidence graph linking artifact -> CBOM -> policy -> waivers/approvals -> probe -> attestation.
	graph := contracts.EvidenceGraph{
		Nodes: []contracts.EvidenceNode{
			{ID: "artifact", Kind: "artifact", Label: req.ArtifactName, Digest: "sha256:" + cbomHash},
			{ID: "cbom", Kind: "cbom", Label: filepath.Base(req.CBOMPath), Digest: "sha256:" + cbomHash},
			{ID: "policy", Kind: "policy", Label: policyOut.Profile + "@" + policyOut.PolicyVersion, Digest: "sha256:" + policyFileHash},
			{ID: "attestation", Kind: "attestation", Label: contracts.PredicateTypeV1},
		},
		Edges: []contracts.EvidenceEdge{
			{From: "artifact", To: "cbom", Relation: "described-by"},
			{From: "cbom", To: "policy", Relation: "evaluated-by"},
			{From: "policy", To: "attestation", Relation: "attested-in"},
		},
	}
	if probeHash != "" {
		graph.Nodes = append(graph.Nodes, contracts.EvidenceNode{ID: "probe", Kind: "probe", Label: filepath.Base(req.ProbePath), Digest: "sha256:" + probeHash})
		graph.Edges = append(graph.Edges, contracts.EvidenceEdge{From: "artifact", To: "probe", Relation: "probed-by"})
		graph.Edges = append(graph.Edges, contracts.EvidenceEdge{From: "probe", To: "attestation", Relation: "attested-in"})
	}
	for i, w := range policyOut.AppliedWaivers {
		id := fmt.Sprintf("waiver-%d", i+1)
		graph.Nodes = append(graph.Nodes, contracts.EvidenceNode{ID: id, Kind: "waiver", Label: w.ID + " (" + w.Owner + ")"})
		graph.Edges = append(graph.Edges, contracts.EvidenceEdge{From: "policy", To: id, Relation: "waived-by"})
	}
	for i, a := range req.Approvals {
		id := fmt.Sprintf("approval-%d", i+1)
		graph.Nodes = append(graph.Nodes, contracts.EvidenceNode{ID: id, Kind: "approval", Label: a})
		graph.Edges = append(graph.Edges, contracts.EvidenceEdge{From: "attestation", To: id, Relation: "approved-by"})
	}

	stmt := contracts.InTotoStatement{
		Type: contracts.InTotoStatementV1,
		Subject: []contracts.InTotoSubject{{
			Name:   req.ArtifactName,
			Digest: map[string]string{"sha256": cbomHash},
		}},
		PredicateType: contracts.PredicateTypeV1,
		Predicate: contracts.MigrationEvidencePred{
			SchemaVersion:  contracts.SchemaVersion,
			Timestamp:      contracts.NowRFC3339(),
			BuilderID:      req.BuilderID,
			CBOMHash:       cbomHash,
			PolicyVersion:  policyOut.PolicyVersion,
			PolicyProfile:  policyOut.Profile,
			PolicyHash:     policyOut.PolicyHash,
			ProbeHash:      probeHash,
			Decision:       policyOut.Decision,
			RiskScore:      policyOut.RiskScore,
			BlockingErrors: policyOut.Summary.BlockingErrors,
			Waivers:        policyOut.AppliedWaivers,
			Approvals:      req.Approvals,
			EvidenceGraph:  graph,
		},
	}

	payload, err := json.Marshal(stmt)
	if err != nil {
		return contracts.DSSEEnvelope{}, stmt, err
	}
	pae := contracts.FormatDSSEPAE(contracts.DSSEPayloadType, payload)
	sig, err := signer.Sign(pae)
	if err != nil {
		return contracts.DSSEEnvelope{}, stmt, fmt.Errorf("sign PAE: %w", err)
	}

	env := contracts.DSSEEnvelope{
		PayloadType: contracts.DSSEPayloadType,
		Payload:     base64.StdEncoding.EncodeToString(payload),
		Signatures: []contracts.DSSESignature{{
			KeyID: signer.KeyID(),
			Sig:   base64.StdEncoding.EncodeToString(sig),
		}},
	}

	if req.TLogPath != "" {
		if err := AppendTLog(req.TLogPath, env, cbomHash, signer.KeyID()); err != nil {
			return env, stmt, fmt.Errorf("append tlog: %w", err)
		}
	}
	return env, stmt, nil
}

type VerifyRequest struct {
	EnvelopePath  string
	TrustRootPath string
	CBOMPath      string
	PolicyPath    string
	ProbePath     string
	TLogPath      string
	Now           time.Time
}

type VerifyResult struct {
	Valid   bool     `json:"valid"`
	Checks  []string `json:"checks"`
	Errors  []string `json:"errors,omitempty"`
	KeyID   string   `json:"keyid,omitempty"`
	Profile string   `json:"profile,omitempty"`
	Decision string  `json:"decision,omitempty"`
}

// Verify independently verifies a DSSE evidence envelope offline (no network, no platform state).
func Verify(req VerifyRequest) VerifyResult {
	res := VerifyResult{Valid: true}
	fail := func(msg string) VerifyResult {
		res.Valid = false
		res.Errors = append(res.Errors, msg)
		return res
	}
	now := req.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}

	var env contracts.DSSEEnvelope
	if err := contracts.ReadJSONFile(req.EnvelopePath, &env); err != nil {
		return fail("read envelope: " + err.Error())
	}
	if env.PayloadType != contracts.DSSEPayloadType {
		return fail("unexpected DSSE payloadType: " + env.PayloadType)
	}
	if len(env.Signatures) == 0 {
		return fail("DSSE envelope contains no signatures")
	}

	var root contracts.TrustRoot
	if err := contracts.ReadJSONFile(req.TrustRootPath, &root); err != nil {
		return fail("read trust root: " + err.Error())
	}
	pubBytes, err := base64.StdEncoding.DecodeString(root.PublicKeyB64)
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		return fail("invalid Ed25519 trust root public key")
	}
	pub := ed25519.PublicKey(pubBytes)

	payload, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return fail("invalid base64 DSSE payload: " + err.Error())
	}
	pae := contracts.FormatDSSEPAE(env.PayloadType, payload)

	sigOK := false
	for _, s := range env.Signatures {
		if s.KeyID != root.KeyID {
			continue
		}
		sigBytes, err := base64.StdEncoding.DecodeString(s.Sig)
		if err != nil || len(sigBytes) != ed25519.SignatureSize {
			continue
		}
		if ed25519.Verify(pub, pae, sigBytes) {
			sigOK = true
			res.KeyID = s.KeyID
			break
		}
	}
	if !sigOK {
		return fail("DSSE signature verification failed against trust root " + root.KeyID)
	}
	res.Checks = append(res.Checks, "dsse-signature:ok")

	var stmt contracts.InTotoStatement
	if err := json.Unmarshal(payload, &stmt); err != nil {
		return fail("invalid in-toto statement JSON: " + err.Error())
	}
	if stmt.Type != contracts.InTotoStatementV1 || stmt.PredicateType != contracts.PredicateTypeV1 {
		return fail("unexpected in-toto type or predicateType")
	}
	res.Profile = stmt.Predicate.PolicyProfile
	res.Decision = stmt.Predicate.Decision
	res.Checks = append(res.Checks, "in-toto-schema:ok")

	// Verify CBOM hash binding if provided.
	if req.CBOMPath != "" {
		cbomHash, _, err := contracts.SHA256File(req.CBOMPath)
		if err != nil {
			return fail("read CBOM: " + err.Error())
		}
		if cbomHash != stmt.Predicate.CBOMHash {
			return fail(fmt.Sprintf("CBOM digest mismatch: expected %s, got %s", stmt.Predicate.CBOMHash, cbomHash))
		}
		res.Checks = append(res.Checks, "cbom-digest:ok")
	}

	// Verify policy output binding if provided.
	if req.PolicyPath != "" {
		var po contracts.PolicyOutput
		if err := contracts.ReadJSONFile(req.PolicyPath, &po); err != nil {
			return fail("read policy output: " + err.Error())
		}
		if po.PolicyHash != stmt.Predicate.PolicyHash || po.PolicyVersion != stmt.Predicate.PolicyVersion {
			return fail("policy hash or version mismatch against attested evidence")
		}
		if po.Decision != stmt.Predicate.Decision {
			return fail("policy decision mismatch against attested evidence")
		}
		res.Checks = append(res.Checks, "policy-binding:ok")
	}

	// Verify probe report digest if provided.
	if req.ProbePath != "" && stmt.Predicate.ProbeHash != "" {
		ph, _, err := contracts.SHA256File(req.ProbePath)
		if err != nil {
			return fail("read probe report: " + err.Error())
		}
		if ph != stmt.Predicate.ProbeHash {
			return fail("probe digest mismatch against attested evidence")
		}
		res.Checks = append(res.Checks, "probe-digest:ok")
	}

	// Reject expired waivers inside the attested evidence.
	for _, w := range stmt.Predicate.Waivers {
		exp, err := parseExpiry(w.ExpiresAt)
		if err != nil || now.After(exp) {
			return fail(fmt.Sprintf("attested waiver %q is expired or invalid (%s)", w.ID, w.ExpiresAt))
		}
	}
	res.Checks = append(res.Checks, "waiver-validity:ok")

	// Verify append-only transparency log chain and inclusion if provided.
	if req.TLogPath != "" {
		envBytes, _ := json.Marshal(env)
		if err := VerifyTLog(req.TLogPath, contracts.SHA256Hex(envBytes)); err != nil {
			return fail("transparency log check failed: " + err.Error())
		}
		res.Checks = append(res.Checks, "transparency-log:ok")
	}
	return res
}

func AppendTLog(path string, env contracts.DSSEEnvelope, subjectDigest, keyID string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	prevHash := strings.Repeat("0", 64)
	nextIdx := 0
	if entries, err := readTLog(path); err == nil && len(entries) > 0 {
		last := entries[len(entries)-1]
		prevHash = last.EntryHash
		nextIdx = last.Index + 1
	}
	envBytes, _ := json.Marshal(env)
	envHash := contracts.SHA256Hex(envBytes)
	ts := contracts.NowRFC3339()
	entry := contracts.TLogEntry{
		Index:          nextIdx,
		Timestamp:      ts,
		EnvelopeSHA256: envHash,
		SubjectDigest:  subjectDigest,
		KeyID:          keyID,
		PrevEntryHash:  prevHash,
	}
	entry.EntryHash = contracts.SHA256Hex([]byte(fmt.Sprintf("%d|%s|%s|%s|%s|%s",
		entry.Index, entry.Timestamp, entry.EnvelopeSHA256, entry.SubjectDigest, entry.KeyID, entry.PrevEntryHash)))

	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	line, _ := json.Marshal(entry)
	_, err = f.Write(append(line, '\n'))
	return err
}

func VerifyTLog(path, mustIncludeEnvSHA256 string) error {
	entries, err := readTLog(path)
	if err != nil {
		return err
	}
	if len(entries) == 0 {
		return fmt.Errorf("transparency log is empty")
	}
	prev := strings.Repeat("0", 64)
	found := mustIncludeEnvSHA256 == ""
	for i, e := range entries {
		if e.Index != i {
			return fmt.Errorf("tlog index break at entry %d", i)
		}
		if e.PrevEntryHash != prev {
			return fmt.Errorf("tlog hash chain break at entry %d", i)
		}
		expected := contracts.SHA256Hex([]byte(fmt.Sprintf("%d|%s|%s|%s|%s|%s",
			e.Index, e.Timestamp, e.EnvelopeSHA256, e.SubjectDigest, e.KeyID, e.PrevEntryHash)))
		if e.EntryHash != expected {
			return fmt.Errorf("tlog entry hash tampered at index %d", i)
		}
		if e.EnvelopeSHA256 == mustIncludeEnvSHA256 {
			found = true
		}
		prev = e.EntryHash
	}
	if !found {
		return fmt.Errorf("envelope hash not present in transparency log")
	}
	return nil
}

func readTLog(path string) ([]contracts.TLogEntry, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []contracts.TLogEntry
	s := bufio.NewScanner(f)
	s.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		if line == "" {
			continue
		}
		var e contracts.TLogEntry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			return nil, fmt.Errorf("corrupt tlog line: %w", err)
		}
		out = append(out, e)
	}
	return out, s.Err()
}

func parseExpiry(s string) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	if t, err := time.Parse("2006-01-02", s); err == nil {
		return t.Add(24*time.Hour - time.Second), nil
	}
	return time.Time{}, fmt.Errorf("invalid date")
}
