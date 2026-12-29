package scan

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/openpqc/openpqc/internal/contracts"
)

type Options struct {
	RootDir        string
	Adapters       []string
	AdapterTimeout time.Duration
	ScanBinaries   bool
	ExcludeNames   []string
	Workers        int    // parallel scanner goroutines (0 = auto)
	NoIgnore       bool   // ignore .openpqcignore if true
	RulesPath      string // optional custom JSON rules file
}

// CustomRuleSpec enables enterprise/org-specific regex crypto rules without recompiling OpenPQC.
type CustomRuleSpec struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Family      string   `json:"family"`
	Primitive   string   `json:"primitive"`
	ParamSet    string   `json:"parameterSet,omitempty"`
	Curve       string   `json:"curve,omitempty"`
	KeySize     int      `json:"keySize,omitempty"`
	ClassicalSL int      `json:"classicalSecurityLevel,omitempty"`
	QuantumSL   int      `json:"nistQuantumSecurityLevel"`
	Risk        string   `json:"quantumRisk"`
	Confidence  float64  `json:"confidence"`
	Remediation string   `json:"remediation"`
	Languages   []string `json:"languages,omitempty"`
	Pattern     string   `json:"pattern"`
}

type rule struct {
	ID          string
	Name        string
	Family      string
	Primitive   string
	ParamSet    string
	Curve       string
	KeySize     int
	ClassicalSL int
	QuantumSL   int
	Risk        string
	Confidence  float64
	Remediation string
	Languages   map[string]bool // empty = all source/config
	Pattern     *regexp.Regexp
	Custom      bool
}

type codeOwnerRule struct {
	Pattern string
	Owner   string
}

var skipDirs = map[string]bool{
	".git": true, "node_modules": true, "vendor": true, "dist": true,
	"build": true, ".next": true, "target": true, "__pycache__": true,
}

var privateKeyExts = map[string]bool{
	".key": true, ".p12": true, ".pfx": true, ".jks": true, ".keystore": true,
}

var privateKeyNames = map[string]bool{
	"id_rsa": true, "id_ecdsa": true, "id_dsa": true, "id_ed25519": true,
}

var sourceExts = map[string]string{
	".go": "go", ".java": "java", ".kt": "java",
	".py": "python", ".js": "js", ".mjs": "js", ".cjs": "js", ".ts": "js", ".tsx": "js", ".jsx": "js",
	".c": "c", ".h": "c", ".cc": "c", ".cpp": "c", ".hpp": "c",
	".rs": "rust",
	".conf": "config", ".cfg": "config", ".cnf": "config", ".ini": "config",
	".yaml": "config", ".yml": "config", ".json": "config", ".toml": "config",
	".tf": "config", ".properties": "config",
}

var binaryExts = map[string]bool{
	".exe": true, ".dll": true, ".so": true, ".dylib": true,
}

var rules = buildRules()

func buildRules() []rule {
	lang := func(ls ...string) map[string]bool {
		m := make(map[string]bool, len(ls))
		for _, l := range ls {
			m[l] = true
		}
		return m
	}
	return []rule{
		// Broken / legacy hashes & symmetric
		{ID: "CR-MD5", Name: "MD5", Family: "MD5", Primitive: "hash", ParamSet: "MD5", ClassicalSL: 0, QuantumSL: 0, Risk: contracts.RiskCritical, Confidence: 0.92,
			Remediation: "Replace MD5 with SHA-256/SHA-384 or SHA3-256.",
			Pattern:     regexp.MustCompile(`(?i)\b(crypto/md5|md5\.New|md5\.Sum|hashlib\.md5|MessageDigest\.getInstance\(["']MD5|createHash\(["']md5|EVP_md5|md5::Md5)\b`)},
		{ID: "CR-SHA1", Name: "SHA-1", Family: "SHA-1", Primitive: "hash", ParamSet: "SHA-1", ClassicalSL: 0, QuantumSL: 0, Risk: contracts.RiskCritical, Confidence: 0.92,
			Remediation: "Replace SHA-1 with SHA-256/SHA-384 or SHA3-256.",
			Pattern:     regexp.MustCompile(`(?i)\b(crypto/sha1|sha1\.New|sha1\.Sum|hashlib\.sha1|MessageDigest\.getInstance\(["']SHA-?1|createHash\(["']sha1|EVP_sha1|sha1::Sha1)\b`)},
		{ID: "CR-RC4", Name: "RC4", Family: "RC4", Primitive: "stream-cipher", ClassicalSL: 0, QuantumSL: 0, Risk: contracts.RiskCritical, Confidence: 0.95,
			Remediation: "Remove RC4; migrate to AES-256-GCM or ChaCha20-Poly1305.",
			Pattern:     regexp.MustCompile(`(?i)\b(crypto/rc4|rc4\.NewCipher|ARC4|TLS_RSA_WITH_RC4|RC4-SHA|RC4-MD5)\b`)},
		{ID: "CR-DES", Name: "DES/3DES", Family: "3DES", Primitive: "block-cipher", ClassicalSL: 112, QuantumSL: 0, Risk: contracts.RiskCritical, Confidence: 0.90,
			Remediation: "Replace DES/3DES with AES-256-GCM.",
			Pattern:     regexp.MustCompile(`(?i)\b(crypto/des|des\.NewCipher|des\.NewTripleDESCipher|DES-CBC3|DESede|3DES|EVP_des_)\b`)},

		// Shor-vulnerable asymmetric crypto
		{ID: "CR-RSA-1024", Name: "RSA-1024", Family: "RSA", Primitive: "pke", ParamSet: "RSA-1024", KeySize: 1024, ClassicalSL: 80, QuantumSL: 0, Risk: contracts.RiskCritical, Confidence: 0.95,
			Remediation: "Urgently retire RSA-1024. Migrate to ML-KEM-768/ML-DSA-65 (or hybrid).",
			Pattern:     regexp.MustCompile(`(?i)(rsa\.GenerateKey\([^,]+,\s*1024\)|key_size\s*=\s*1024|modulusLength\s*:\s*1024|KeyPairGenerator.*RSA.*1024|rsa:1024|RSA[-_ ]?1024)`)},
		{ID: "CR-RSA", Name: "RSA", Family: "RSA", Primitive: "signature", ParamSet: "RSA", ClassicalSL: 112, QuantumSL: 0, Risk: contracts.RiskHigh, Confidence: 0.88,
			Remediation: "Plan migration from RSA to ML-DSA (FIPS 204) / ML-KEM (FIPS 203) or hybrid.",
			Pattern:     regexp.MustCompile(`(?i)\b(crypto/rsa|rsa\.GenerateKey|rsa\.SignPKCS1v15|rsa\.SignPSS|rsa\.EncryptOAEP|generate_private_key|RSA_generate_key|KeyPairGenerator\.getInstance\(["']RSA|generateKeyPairSync\(["']rsa|rsa::RsaPrivateKey|ssl_rsa_)\b`)},
		{ID: "CR-ECDSA", Name: "ECDSA", Family: "ECDSA", Primitive: "signature", ParamSet: "ECDSA", ClassicalSL: 128, QuantumSL: 0, Risk: contracts.RiskHigh, Confidence: 0.88,
			Remediation: "Plan migration from ECDSA to ML-DSA-65/87 (FIPS 204) or SLH-DSA (FIPS 205).",
			Pattern:     regexp.MustCompile(`(?i)\b(crypto/ecdsa|ecdsa\.GenerateKey|ecdsa\.Sign|ECDSA|ec\.GenerateKey|SHA256withECDSA|ecdsa::SigningKey|p256::ecdsa)\b`)},
		{ID: "CR-ECDH", Name: "ECDH/X25519", Family: "ECDH", Primitive: "key-agree", ParamSet: "ECDH/X25519", ClassicalSL: 128, QuantumSL: 0, Risk: contracts.RiskHigh, Confidence: 0.86,
			Remediation: "Enable hybrid PQC key exchange (X25519MLKEM768 or SecP256r1MLKEM768).",
			Pattern:     regexp.MustCompile(`(?i)\b(crypto/ecdh|ecdh\.X25519|ecdh\.P256|ecdh\.P384|X25519PrivateKey|KeyAgreement\.getInstance\(["']ECDH|curve25519-sha256|ecdh-sha2-nistp)\b`)},
		{ID: "CR-ED25519", Name: "Ed25519", Family: "Ed25519", Primitive: "signature", ParamSet: "Ed25519", ClassicalSL: 128, QuantumSL: 0, Risk: contracts.RiskHigh, Confidence: 0.90,
			Remediation: "Ed25519 is classically strong but Shor-vulnerable; track migration to ML-DSA / composite signatures.",
			Pattern:     regexp.MustCompile(`(?i)\b(crypto/ed25519|ed25519\.GenerateKey|ed25519\.Sign|Ed25519PrivateKey|ed25519-dalek|ssh-ed25519)\b`)},
		{ID: "CR-DSA", Name: "DSA", Family: "DSA", Primitive: "signature", ParamSet: "DSA", ClassicalSL: 112, QuantumSL: 0, Risk: contracts.RiskCritical, Confidence: 0.92,
			Remediation: "Retire DSA immediately; migrate to ML-DSA (FIPS 204).",
			Pattern:     regexp.MustCompile(`(?i)\b(crypto/dsa|ssh-dss|DSA_generate_key|KeyPairGenerator\.getInstance\(["']DSA)\b`)},
		{ID: "CR-DH", Name: "Diffie-Hellman", Family: "DH", Primitive: "key-agree", ParamSet: "DH", ClassicalSL: 112, QuantumSL: 0, Risk: contracts.RiskHigh, Confidence: 0.85,
			Remediation: "Replace classical DH with hybrid X25519MLKEM768 or ML-KEM.",
			Pattern:     regexp.MustCompile(`(?i)\b(diffie-hellman-group|DH_generate_key|KeyAgreement\.getInstance\(["']DH|ssl_dhparam)\b`)},

		// Symmetric / TLS config
		{ID: "CR-AES-128", Name: "AES-128", Family: "AES", Primitive: "ae", ParamSet: "AES-128", KeySize: 128, ClassicalSL: 128, QuantumSL: 1, Risk: contracts.RiskMedium, Confidence: 0.82,
			Remediation: "Upgrade to AES-256-GCM to maintain CNSA 2.0 / Grover margin.",
			Pattern:     regexp.MustCompile(`(?i)\b(AES-128|aes-128-gcm|aes-128-cbc|TLS_AES_128_GCM_SHA256|TLS_ECDHE_.*AES_128)\b`)},
		{ID: "CR-AES-256", Name: "AES-256", Family: "AES", Primitive: "ae", ParamSet: "AES-256", KeySize: 256, ClassicalSL: 256, QuantumSL: 5, Risk: contracts.RiskSafe, Confidence: 0.85,
			Remediation: "No action required; AES-256 meets CNSA 2.0 symmetric requirements.",
			Pattern:     regexp.MustCompile(`(?i)\b(AES-256|aes-256-gcm|TLS_AES_256_GCM_SHA384)\b`)},
		{ID: "CR-TLS-LEGACY", Name: "Legacy TLS 1.0/1.1/1.2", Family: "TLS", Primitive: "protocol", ParamSet: "TLS<=1.2", ClassicalSL: 112, QuantumSL: 0, Risk: contracts.RiskHigh, Confidence: 0.90,
			Remediation: "Enforce TLS 1.3 minimum with hybrid X25519MLKEM768 key exchange.",
			Languages:   lang("config", "go", "python", "js", "java", "c", "rust"),
			Pattern:     regexp.MustCompile(`(?i)(TLSv1(\.0|\.1)?\b|MinVersion:\s*tls\.VersionTLS1[012]|PROTOCOL_TLSv1(_1)?|ssl_protocols\s+[^;\n]*(TLSv1\b|TLSv1\.1|TLSv1\.2)|minVersion\s*[:=]\s*["']TLSv1\.[012])`)},
		{ID: "CR-TLS-13", Name: "TLS 1.3", Family: "TLS", Primitive: "protocol", ParamSet: "TLS1.3", ClassicalSL: 128, QuantumSL: 0, Risk: contracts.RiskMedium, Confidence: 0.80,
			Remediation: "Verify TLS 1.3 enables hybrid PQC groups (X25519MLKEM768 / SecP256r1MLKEM768).",
			Languages:   lang("config", "go", "python", "js", "java", "c", "rust"),
			Pattern:     regexp.MustCompile(`(?i)(TLSv1\.3|VersionTLS13|ssl_protocols\s+[^;\n]*TLSv1\.3)`)},
		{ID: "CR-SSH-CONFIG", Name: "SSH KexAlgorithms", Family: "SSH", Primitive: "protocol", ParamSet: "SSH-KEX", ClassicalSL: 128, QuantumSL: 0, Risk: contracts.RiskMedium, Confidence: 0.88,
			Remediation: "Prioritize mlkem768x25519-sha256 or sntrup761x25519-sha512 in KexAlgorithms.",
			Languages:   lang("config"),
			Pattern:     regexp.MustCompile(`(?i)^\s*KexAlgorithms\s+`)},
		{ID: "CR-K8S-TLS", Name: "Kubernetes TLS Policy", Family: "TLS", Primitive: "protocol", ParamSet: "K8s-Ingress", ClassicalSL: 128, QuantumSL: 0, Risk: contracts.RiskMedium, Confidence: 0.82,
			Remediation: "Configure ingress/Envoy for TLS 1.3 with X25519MLKEM768 and plan cert migration.",
			Languages:   lang("config"),
			Pattern:     regexp.MustCompile(`(?i)(ssl-protocols|tls\.crt|secretName:.*tls|ingress\.kubernetes\.io/ssl)`)},
		{ID: "CR-CLOUD-TLS", Name: "Cloud TLS Policy", Family: "TLS", Primitive: "protocol", ParamSet: "Cloud-TLS", ClassicalSL: 128, QuantumSL: 0, Risk: contracts.RiskMedium, Confidence: 0.80,
			Remediation: "Select a cloud TLS policy that enforces TLS 1.3 and hybrid ML-KEM support.",
			Languages:   lang("config"),
			Pattern:     regexp.MustCompile(`(?i)(ELBSecurityPolicy-|TLS_1_2|minimum_tls_version|ssl_policy|SslPolicy)`)},

		// Post-quantum & hybrid (positive detections!)
		{ID: "CR-MLKEM", Name: "ML-KEM", Family: "ML-KEM", Primitive: "kem", ParamSet: "ML-KEM-768/1024", ClassicalSL: 192, QuantumSL: 3, Risk: contracts.RiskSafe, Confidence: 0.96,
			Remediation: "Quantum-resistant KEM (NIST FIPS 203). Ensure validated parameter sets.",
			Pattern:     regexp.MustCompile(`(?i)\b(crypto/mlkem|mlkem\.GenerateKey|ML-KEM-?(512|768|1024)|mlkem(512|768|1024)|kyber(512|768|1024)|OQS_KEM_alg_ml_kem)\b`)},
		{ID: "CR-HYBRID-TLS", Name: "Hybrid PQC Key Exchange", Family: "X25519MLKEM768", Primitive: "key-agree", ParamSet: "X25519MLKEM768", ClassicalSL: 128, QuantumSL: 3, Risk: contracts.RiskHybrid, Confidence: 0.96,
			Remediation: "Hybrid PQC+classical exchange enabled. Verify no classical-only downgrade path.",
			Pattern:     regexp.MustCompile(`(?i)\b(X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|X25519Kyber768|mlkem768x25519-sha256|sntrup761x25519-sha512)\b`)},
		{ID: "CR-MLDSA", Name: "ML-DSA", Family: "ML-DSA", Primitive: "signature", ParamSet: "ML-DSA-65/87", ClassicalSL: 192, QuantumSL: 3, Risk: contracts.RiskSafe, Confidence: 0.96,
			Remediation: "Quantum-resistant signature (NIST FIPS 204).",
			Pattern:     regexp.MustCompile(`(?i)\b(ML-DSA-?(44|65|87)|mldsa(44|65|87)|dilithium[235]|OQS_SIG_alg_ml_dsa)\b`)},
		{ID: "CR-SLHDSA", Name: "SLH-DSA", Family: "SLH-DSA", Primitive: "signature", ParamSet: "SLH-DSA", ClassicalSL: 192, QuantumSL: 3, Risk: contracts.RiskSafe, Confidence: 0.95,
			Remediation: "Quantum-resistant hash-based signature (NIST FIPS 205).",
			Pattern:     regexp.MustCompile(`(?i)\b(SLH-DSA|SPHINCS\+|OQS_SIG_alg_sphincs)\b`)},
	}
}

type scanTask struct {
	idx  int
	path string
	rel  string
	kind string // manifest, cert, binary, text
	lang string
}

type scanTaskResult struct {
	comps       []contracts.CBOMComponent
	privSkipped int
}

// Scan discovers cryptographic assets under opts.RootDir using a parallel worker pool and emits a deterministic CycloneDX 1.6 CBOM.
func Scan(opts Options) (contracts.CBOM, error) {
	if opts.RootDir == "" {
		return contracts.CBOM{}, fmt.Errorf("root directory is required")
	}
	info, err := os.Stat(opts.RootDir)
	if err != nil {
		return contracts.CBOM{}, fmt.Errorf("cannot access %s: %w", opts.RootDir, err)
	}
	if !info.IsDir() {
		return contracts.CBOM{}, fmt.Errorf("scan target must be a directory: %s", opts.RootDir)
	}

	activeRules := rules
	if opts.RulesPath != "" {
		extra, err := loadCustomRules(opts.RulesPath)
		if err != nil {
			return contracts.CBOM{}, fmt.Errorf("load custom rules: %w", err)
		}
		combined := make([]rule, 0, len(rules)+len(extra))
		combined = append(combined, rules...)
		combined = append(combined, extra...)
		activeRules = combined
	}

	var ignores []string
	if !opts.NoIgnore {
		ignores = loadIgnorePatterns(opts.RootDir)
	}
	absRulesPath := ""
	if opts.RulesPath != "" {
		if ap, err := filepath.Abs(opts.RulesPath); err == nil {
			absRulesPath = filepath.Clean(ap)
		}
	}

	owners := loadCodeOwners(opts.RootDir)
	cbom := contracts.CBOM{
		BOMFormat:    contracts.CycloneDXFormat,
		SpecVersion:  contracts.CycloneDXSpecVer,
		SerialNumber: "urn:uuid:" + contracts.SHA256Hex([]byte(opts.RootDir+contracts.NowRFC3339()))[:32],
		Version:      1,
		Metadata: contracts.CBOMMetadata{
			Timestamp: contracts.NowRFC3339(),
			Tools: contracts.CBOMTools{
				Components: []contracts.CBOMToolComponent{{
					Type:    "application",
					Author:  "OpenPQC",
					Name:    "pqcscan",
					Version: contracts.ToolVersion,
				}},
			},
			Properties: []contracts.Property{
				{Name: "openpqc:schemaVersion", Value: contracts.SchemaVersion},
				{Name: "openpqc:target", Value: filepath.Base(opts.RootDir)},
			},
		},
		Components:   []contracts.CBOMComponent{},
		Dependencies: []contracts.CBOMDep{},
	}

	var tasks []scanTask
	privateKeysSkipped := 0

	err = filepath.WalkDir(opts.RootDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		rel, _ := filepath.Rel(opts.RootDir, path)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			if rel != "." && (matchesIgnore(rel, d.Name(), true, ignores) || matchesExclude(rel, d.Name(), opts.ExcludeNames)) {
				return filepath.SkipDir
			}
			return nil
		}

		base := strings.ToLower(d.Name())
		ext := strings.ToLower(filepath.Ext(base))

		if matchesIgnore(rel, d.Name(), false, ignores) || matchesExclude(rel, d.Name(), opts.ExcludeNames) {
			return nil
		}
		if absRulesPath != "" {
			if ap, err := filepath.Abs(path); err == nil && filepath.Clean(ap) == absRulesPath {
				return nil
			}
		}

		// Skip symlinks to prevent traversal outside target root (SPEC-006).
		if d.Type()&fs.ModeSymlink != 0 {
			return nil
		}

		// Security control (SPEC-006): never read private key files.
		if privateKeyExts[ext] || privateKeyNames[base] {
			privateKeysSkipped++
			return nil
		}

		if isManifestFile(base) {
			tasks = append(tasks, scanTask{idx: len(tasks), path: path, rel: rel, kind: "manifest"})
			return nil
		}
		if ext == ".pem" || ext == ".crt" || ext == ".cer" || ext == ".der" {
			tasks = append(tasks, scanTask{idx: len(tasks), path: path, rel: rel, kind: "cert"})
			return nil
		}
		if opts.ScanBinaries && binaryExts[ext] {
			tasks = append(tasks, scanTask{idx: len(tasks), path: path, rel: rel, kind: "binary"})
			return nil
		}

		lang, ok := sourceExts[ext]
		if !ok {
			if base == "sshd_config" || base == "ssh_config" || base == "openssl.cnf" || base == "nginx.conf" {
				lang = "config"
			} else {
				return nil
			}
		}
		tasks = append(tasks, scanTask{idx: len(tasks), path: path, rel: rel, kind: "text", lang: lang})
		return nil
	})
	if err != nil {
		return contracts.CBOM{}, err
	}

	workers := opts.Workers
	if workers <= 0 {
		workers = runtime.NumCPU()
	}
	if workers < 1 {
		workers = 1
	}
	if workers > 16 {
		workers = 16
	}
	if len(tasks) < workers && len(tasks) > 0 {
		workers = len(tasks)
	}

	results := make([]scanTaskResult, len(tasks))
	if len(tasks) > 0 {
		taskCh := make(chan scanTask, len(tasks))
		for _, t := range tasks {
			taskCh <- t
		}
		close(taskCh)

		var wg sync.WaitGroup
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for t := range taskCh {
					results[t.idx] = executeScanTask(t, owners, activeRules)
				}
			}()
		}
		wg.Wait()
	}

	var allComps []contracts.CBOMComponent
	for _, r := range results {
		privateKeysSkipped += r.privSkipped
		allComps = append(allComps, r.comps...)
	}

	// Run optional external stdin/stdout JSON adapters.
	timeout := opts.AdapterTimeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	for _, adapterCmd := range opts.Adapters {
		resp, err := runAdapter(adapterCmd, opts.RootDir, timeout)
		if err != nil {
			return contracts.CBOM{}, fmt.Errorf("adapter %q failed: %w", adapterCmd, err)
		}
		for _, f := range resp.Findings {
			owner := matchOwner(f.Location, owners)
			c := contracts.CBOMComponent{
				Type: "cryptographic-asset",
				Name: f.Algorithm,
				CryptoProperties: &contracts.CryptoProperties{
					AssetType: "algorithm",
					AlgorithmProperties: &contracts.AlgorithmProperties{
						Primitive:              f.Primitive,
						ParameterSetIdentifier: f.Algorithm,
					},
				},
				Evidence: &contracts.ComponentEvid{
					Occurrences: []contracts.Occurrence{{Location: f.Location, Line: f.Line}},
				},
				Properties: []contracts.Property{
					{Name: "openpqc:source", Value: "adapter:" + resp.Adapter.Name},
					{Name: "openpqc:ruleId", Value: f.ID},
					{Name: "openpqc:family", Value: f.Family},
					{Name: "openpqc:quantumRisk", Value: f.QuantumRisk},
					{Name: "openpqc:confidence", Value: fmt.Sprintf("%.2f", f.Confidence)},
					{Name: "openpqc:owner", Value: owner},
					{Name: "openpqc:remediation", Value: f.Remediation},
				},
			}
			allComps = append(allComps, c)
		}
	}

	// Deterministic sort guarantees reproducible CBOMs & clean diffs across runs/workers.
	sort.Slice(allComps, func(i, j int) bool {
		li, lineI := compLocation(allComps[i])
		lj, lineJ := compLocation(allComps[j])
		if li != lj {
			return li < lj
		}
		if lineI != lineJ {
			return lineI < lineJ
		}
		ri := contracts.GetProperty(allComps[i].Properties, "openpqc:ruleId")
		rj := contracts.GetProperty(allComps[j].Properties, "openpqc:ruleId")
		if ri != rj {
			return ri < rj
		}
		return allComps[i].Name < allComps[j].Name
	})

	fileDeps := map[string][]string{}
	for i := range allComps {
		prefix := "crypto"
		switch contracts.GetProperty(allComps[i].Properties, "openpqc:source") {
		case "x509":
			prefix = "cert"
		case "manifest":
			prefix = "lib"
		case "binary":
			prefix = "bin"
		}
		ref := fmt.Sprintf("%s-%04d", prefix, i+1)
		allComps[i].BOMRef = ref
		loc, _ := compLocation(allComps[i])
		if loc != "" {
			fileDeps[loc] = append(fileDeps[loc], ref)
		}
	}
	cbom.Components = allComps

	// Build crypto dependency graph.
	var files []string
	for k := range fileDeps {
		files = append(files, k)
	}
	sort.Strings(files)
	for _, f := range files {
		cbom.Dependencies = append(cbom.Dependencies, contracts.CBOMDep{
			Ref:       "file:" + f,
			DependsOn: fileDeps[f],
		})
	}
	cbom.Metadata.Properties = append(cbom.Metadata.Properties,
		contracts.Property{Name: "openpqc:privateKeysSkipped", Value: strconv.Itoa(privateKeysSkipped)},
		contracts.Property{Name: "openpqc:totalFindings", Value: strconv.Itoa(len(cbom.Components))},
	)
	return cbom, nil
}

func executeScanTask(t scanTask, owners []codeOwnerRule, activeRules []rule) scanTaskResult {
	switch t.kind {
	case "manifest":
		if raw, err := os.ReadFile(t.path); err == nil && len(raw) <= 1024*1024 {
			return scanTaskResult{comps: scanManifestContent(t.rel, strings.Split(string(raw), "\n"), owners)}
		}
		return scanTaskResult{}
	case "cert":
		comps, skipped := scanCertificateFile(t.path, t.rel, owners)
		return scanTaskResult{comps: comps, privSkipped: skipped}
	case "binary":
		return scanTaskResult{comps: scanBinaryFile(t.path, t.rel, owners)}
	default:
		comps, skipped := scanTextFile(t.path, t.rel, t.lang, owners, activeRules)
		return scanTaskResult{comps: comps, privSkipped: skipped}
	}
}

func compLocation(c contracts.CBOMComponent) (string, int) {
	if c.Evidence != nil && len(c.Evidence.Occurrences) > 0 {
		return c.Evidence.Occurrences[0].Location, c.Evidence.Occurrences[0].Line
	}
	return "", 0
}

func scanTextFile(path, rel, lang string, owners []codeOwnerRule, activeRules []rule) ([]contracts.CBOMComponent, int) {
	fi, err := os.Stat(path)
	if err != nil || fi.Size() > 2*1024*1024 {
		return nil, 0
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, 0
	}
	// Peek header to avoid reading PEM private keys disguised with non-key extension.
	if checkPrivateHeader(raw) {
		return nil, 1
	}

	// For Go files, prefer real AST parsing (go/parser + go/ast) to prevent false positives inside
	// comments, regex pattern definitions, HTML templates, and multi-line strings.
	if lang == "go" {
		if astComps, parsed := scanGoAST(path, rel, raw, owners, activeRules); parsed {
			return astComps, 0
		}
	}

	var out []contracts.CBOMComponent
	owner := matchOwner(rel, owners)
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	lineNo := 0
	inBlockComment := false
	inPyDocstring := false
	for scanner.Scan() {
		lineNo++
		origLine := scanner.Text()
		if strings.Contains(origLine, "openpqc:ignore") {
			continue
		}
		trimmed := strings.TrimSpace(origLine)
		if trimmed == "" {
			continue
		}
		// Track multi-line block comments (C/Go/Java/JS/Rust) & Python docstrings to reduce false positives.
		if lang == "python" {
			if strings.Count(trimmed, `"""`)%2 == 1 || strings.Count(trimmed, `'''`)%2 == 1 {
				inPyDocstring = !inPyDocstring
				continue
			}
			if inPyDocstring {
				continue
			}
		}
		if inBlockComment {
			if strings.Contains(trimmed, "*/") {
				inBlockComment = false
			}
			continue
		}
		if strings.HasPrefix(trimmed, "/*") {
			if !strings.Contains(trimmed, "*/") {
				inBlockComment = true
			}
			continue
		}
		// Skip pure single-line comments to reduce false positives.
		if strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "*") || (strings.HasPrefix(trimmed, "#") && lang != "c") {
			continue
		}

		// Strip inline trailing comments outside string literals before rule matching.
		line := stripInlineComment(origLine, lang)
		trimmed = strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}

		// Handle SSH KexAlgorithms line specially to check if hybrid PQC is present!
		if lang == "config" && strings.HasPrefix(strings.ToLower(trimmed), "kexalgorithms ") {
			lower := strings.ToLower(trimmed)
			risk := contracts.RiskHigh
			rem := "Add mlkem768x25519-sha256 or sntrup761x25519-sha512 first in KexAlgorithms."
			qsl := 0
			if strings.Contains(lower, "mlkem768x25519") || strings.Contains(lower, "sntrup761x25519") {
				risk = contracts.RiskHybrid
				rem = "Hybrid PQC SSH KEX present; ensure legacy fallback algorithms are removed over time."
				qsl = 3
			}
			out = append(out, contracts.CBOMComponent{
				Type: "cryptographic-asset",
				Name: "SSH-KexAlgorithms",
				CryptoProperties: &contracts.CryptoProperties{
					AssetType: "protocol",
					ProtocolProperties: &contracts.ProtocolProperties{
						Type:    "ssh",
						Version: "SSH-2.0",
					},
					AlgorithmProperties: &contracts.AlgorithmProperties{
						Primitive:              "key-agree",
						ParameterSetIdentifier: "SSH-KEX",
						NistQuantumSecurityLvl: qsl,
					},
				},
				Evidence: &contracts.ComponentEvid{Occurrences: []contracts.Occurrence{{Location: rel, Line: lineNo}}},
				Properties: []contracts.Property{
					{Name: "openpqc:source", Value: "config"},
					{Name: "openpqc:ruleId", Value: "CR-SSH-CONFIG"},
					{Name: "openpqc:family", Value: "SSH"},
					{Name: "openpqc:quantumRisk", Value: risk},
					{Name: "openpqc:confidence", Value: "0.94"},
					{Name: "openpqc:owner", Value: owner},
					{Name: "openpqc:remediation", Value: rem},
				},
			})
			continue
		}

		seenOnLine := map[string]bool{}
		for _, r := range activeRules {
			if r.ID == "CR-SSH-CONFIG" {
				continue
			}
			if len(r.Languages) > 0 && !r.Languages[lang] {
				continue
			}
			if !r.Pattern.MatchString(line) {
				continue
			}
			// Avoid double-reporting RSA when RSA-1024 matched the same line.
			if r.ID == "CR-RSA" && seenOnLine["CR-RSA-1024"] {
				continue
			}
			// Avoid double-reporting TLS 1.2/1.3 generic if already tagged hybrid on same line.
			if r.ID == "CR-TLS-13" && seenOnLine["CR-HYBRID-TLS"] {
				continue
			}
			seenOnLine[r.ID] = true

			out = append(out, contracts.CBOMComponent{
				Type: "cryptographic-asset",
				Name: r.Name,
				CryptoProperties: &contracts.CryptoProperties{
					AssetType: "algorithm",
					AlgorithmProperties: &contracts.AlgorithmProperties{
						Primitive:              r.Primitive,
						ParameterSetIdentifier: r.ParamSet,
						Curve:                  r.Curve,
						ClassicalSecurityLevel: r.ClassicalSL,
						NistQuantumSecurityLvl: r.QuantumSL,
					},
				},
				Evidence: &contracts.ComponentEvid{
					Occurrences: []contracts.Occurrence{{Location: rel, Line: lineNo}},
				},
				Properties: []contracts.Property{
					{Name: "openpqc:source", Value: lang},
					{Name: "openpqc:ruleId", Value: r.ID},
					{Name: "openpqc:family", Value: r.Family},
					{Name: "openpqc:quantumRisk", Value: r.Risk},
					{Name: "openpqc:confidence", Value: fmt.Sprintf("%.2f", r.Confidence)},
					{Name: "openpqc:owner", Value: owner},
					{Name: "openpqc:remediation", Value: r.Remediation},
				},
			})
		}
	}
	return out, 0
}

func scanCertificateFile(path, rel string, owners []codeOwnerRule) ([]contracts.CBOMComponent, int) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, 0
	}
	// Never process PEM blocks containing private keys.
	if bytes.Contains(raw, []byte("PRIVATE KEY-----")) {
		return nil, 1
	}

	var certs []*x509.Certificate
	rest := raw
	for len(rest) > 0 {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type == "CERTIFICATE" {
			if c, err := x509.ParseCertificate(block.Bytes); err == nil {
				certs = append(certs, c)
			}
		}
	}
	if len(certs) == 0 {
		if c, err := x509.ParseCertificate(raw); err == nil {
			certs = append(certs, c)
		}
	}

	var out []contracts.CBOMComponent
	owner := matchOwner(rel, owners)
	for _, c := range certs {
		algo, keySize, risk, rem := classifyCertKey(c)
		out = append(out, contracts.CBOMComponent{
			Type: "cryptographic-asset",
			Name: fmt.Sprintf("X.509:%s", c.Subject.CommonName),
			CryptoProperties: &contracts.CryptoProperties{
				AssetType: "certificate",
				CertificateProps: &contracts.CertificateProps{
					SubjectName:          c.Subject.String(),
					IssuerName:           c.Issuer.String(),
					NotValidBefore:       c.NotBefore.UTC().Format(time.RFC3339),
					NotValidAfter:        c.NotAfter.UTC().Format(time.RFC3339),
					SignatureAlgorithm:   c.SignatureAlgorithm.String(),
					SubjectPublicKeyAlgo: algo,
					KeySizeBits:          keySize,
					FingerprintSHA256:    contracts.SHA256Hex(c.Raw),
				},
			},
			Evidence: &contracts.ComponentEvid{Occurrences: []contracts.Occurrence{{Location: rel, Line: 1}}},
			Properties: []contracts.Property{
				{Name: "openpqc:source", Value: "x509"},
				{Name: "openpqc:ruleId", Value: "CR-X509-" + strings.ToUpper(strings.ReplaceAll(algo, "-", ""))},
				{Name: "openpqc:family", Value: algo},
				{Name: "openpqc:quantumRisk", Value: risk},
				{Name: "openpqc:confidence", Value: "1.00"},
				{Name: "openpqc:owner", Value: owner},
				{Name: "openpqc:remediation", Value: rem},
			},
		})
	}
	return out, 0
}

func classifyCertKey(c *x509.Certificate) (algo string, bits int, risk, rem string) {
	switch pub := c.PublicKey.(type) {
	case *rsa.PublicKey:
		bits = pub.N.BitLen()
		algo = fmt.Sprintf("RSA-%d", bits)
		if bits < 2048 {
			return algo, bits, contracts.RiskCritical, "Replace <2048-bit RSA certificate immediately; plan ML-DSA migration."
		}
		return algo, bits, contracts.RiskHigh, "RSA certificate is Shor-vulnerable; plan migration to ML-DSA or composite PQC certificate."
	case *ecdsa.PublicKey:
		bits = pub.Curve.Params().BitSize
		algo = fmt.Sprintf("ECDSA-P%d", bits)
		return algo, bits, contracts.RiskHigh, "ECDSA certificate is Shor-vulnerable; track CA roadmap for ML-DSA/composite certs."
	case ed25519.PublicKey:
		return "Ed25519", 256, contracts.RiskHigh, "Ed25519 certificate is Shor-vulnerable; track migration to ML-DSA."
	default:
		return c.PublicKeyAlgorithm.String(), 0, contracts.RiskUnknown, "Verify certificate public-key algorithm against NIST IR 8547 / CNSA 2.0."
	}
}

func scanBinaryFile(path, rel string, owners []codeOwnerRule) []contracts.CBOMComponent {
	fi, err := os.Stat(path)
	if err != nil || fi.Size() > 32*1024*1024 {
		return nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	indicators := []struct {
		token, name, family, risk, rem string
	}{
		{"OPENSSL_init_ssl", "OpenSSL-TLS", "OpenSSL", contracts.RiskMedium, "Verify linked OpenSSL >= 3.5 for native ML-KEM/ML-DSA support."},
		{"BORINGSSL", "BoringSSL-TLS", "BoringSSL", contracts.RiskMedium, "Verify BoringSSL build includes X25519MLKEM768."},
		{"RSA_public_encrypt", "RSA (binary)", "RSA", contracts.RiskHigh, "Binary references RSA encryption symbol; inspect crypto library usage."},
		{"ECDSA_do_sign", "ECDSA (binary)", "ECDSA", contracts.RiskHigh, "Binary references ECDSA signing symbol; plan ML-DSA transition."},
		{"EVP_md5", "MD5 (binary)", "MD5", contracts.RiskCritical, "Binary references MD5 symbol; replace with SHA-256/SHA-384."},
		{"EVP_sha1", "SHA-1 (binary)", "SHA-1", contracts.RiskCritical, "Binary references SHA-1 symbol; replace with SHA-256/SHA-384."},
		{"OQS_KEM_alg_ml_kem", "ML-KEM (liboqs)", "ML-KEM", contracts.RiskSafe, "Post-quantum liboqs ML-KEM indicator found."},
		{"OQS_SIG_alg_ml_dsa", "ML-DSA (liboqs)", "ML-DSA", contracts.RiskSafe, "Post-quantum liboqs ML-DSA indicator found."},
	}
	owner := matchOwner(rel, owners)
	var out []contracts.CBOMComponent
	for _, ind := range indicators {
		if bytes.Contains(b, []byte(ind.token)) {
			out = append(out, contracts.CBOMComponent{
				Type: "cryptographic-asset",
				Name: ind.name,
				CryptoProperties: &contracts.CryptoProperties{
					AssetType: "algorithm",
					AlgorithmProperties: &contracts.AlgorithmProperties{
						ExecutionEnvironment:   "binary",
						ParameterSetIdentifier: ind.token,
					},
				},
				Evidence: &contracts.ComponentEvid{Occurrences: []contracts.Occurrence{{Location: rel}}},
				Properties: []contracts.Property{
					{Name: "openpqc:source", Value: "binary"},
					{Name: "openpqc:ruleId", Value: "CR-BIN"},
					{Name: "openpqc:family", Value: ind.family},
					{Name: "openpqc:quantumRisk", Value: ind.risk},
					{Name: "openpqc:confidence", Value: "0.70"},
					{Name: "openpqc:owner", Value: owner},
					{Name: "openpqc:remediation", Value: ind.rem},
				},
			})
		}
	}
	return out
}

func runAdapter(adapterPath, rootDir string, timeout time.Duration) (contracts.AdapterResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	// Verify capabilities first.
	capCmd := exec.CommandContext(ctx, adapterPath, "--capabilities")
	capOut, err := capCmd.Output()
	if err != nil {
		return contracts.AdapterResponse{}, fmt.Errorf("--capabilities failed: %w", err)
	}
	var caps contracts.AdapterCapabilities
	if err := json.Unmarshal(capOut, &caps); err != nil {
		return contracts.AdapterResponse{}, fmt.Errorf("invalid capabilities JSON: %w", err)
	}
	if caps.ProtocolVersion != contracts.AdapterProtocolV1 {
		return contracts.AdapterResponse{}, fmt.Errorf("unsupported adapter protocol %q", caps.ProtocolVersion)
	}

	reqPayload, _ := json.Marshal(map[string]string{"rootDir": rootDir})
	scanCmd := exec.CommandContext(ctx, adapterPath, "scan")
	scanCmd.Stdin = bytes.NewReader(reqPayload)
	out, err := scanCmd.Output()
	if err != nil {
		return contracts.AdapterResponse{}, fmt.Errorf("scan command failed: %w", err)
	}
	var resp contracts.AdapterResponse
	if err := json.Unmarshal(out, &resp); err != nil {
		return contracts.AdapterResponse{}, fmt.Errorf("invalid adapter response JSON: %w", err)
	}
	if errs := contracts.ValidateAdapterResponse(resp); len(errs) > 0 {
		return contracts.AdapterResponse{}, fmt.Errorf("adapter contract violation: %s", strings.Join(errs, "; "))
	}
	return resp, nil
}

func loadCodeOwners(root string) []codeOwnerRule {
	for _, candidate := range []string{"CODEOWNERS", ".github/CODEOWNERS"} {
		b, err := os.ReadFile(filepath.Join(root, candidate))
		if err != nil {
			continue
		}
		var out []codeOwnerRule
		for _, line := range strings.Split(string(b), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				out = append(out, codeOwnerRule{Pattern: strings.TrimPrefix(fields[0], "/"), Owner: fields[1]})
			}
		}
		return out
	}
	return nil
}

func matchOwner(rel string, rules []codeOwnerRule) string {
	owner := "unassigned"
	for _, r := range rules {
		p := strings.TrimSuffix(r.Pattern, "/")
		if strings.HasPrefix(rel, p) || r.Pattern == "*" {
			owner = r.Owner
		}
	}
	return owner
}

func loadIgnorePatterns(root string) []string {
	b, err := os.ReadFile(filepath.Join(root, ".openpqcignore"))
	if err != nil {
		return nil
	}
	var out []string
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, filepath.ToSlash(line))
	}
	return out
}

func matchesExclude(rel, base string, excludes []string) bool {
	for _, ex := range excludes {
		ex = filepath.ToSlash(strings.TrimSpace(ex))
		if ex == "" {
			continue
		}
		clean := strings.TrimSuffix(ex, "/")
		if strings.EqualFold(base, clean) || strings.EqualFold(rel, clean) || strings.HasPrefix(strings.ToLower(rel), strings.ToLower(clean)+"/") {
			return true
		}
		if ok, _ := filepath.Match(ex, base); ok {
			return true
		}
		if ok, _ := filepath.Match(ex, rel); ok {
			return true
		}
	}
	return false
}

func matchesIgnore(rel, base string, isDir bool, patterns []string) bool {
	for _, pat := range patterns {
		dirOnly := strings.HasSuffix(pat, "/")
		clean := strings.TrimSuffix(pat, "/")
		if clean == "" {
			continue
		}
		if dirOnly {
			if isDir && (strings.EqualFold(rel, clean) || strings.EqualFold(base, clean)) {
				return true
			}
			if strings.HasPrefix(strings.ToLower(rel), strings.ToLower(clean)+"/") {
				return true
			}
			continue
		}
		if strings.EqualFold(rel, clean) || strings.EqualFold(base, clean) {
			return true
		}
		if ok, _ := filepath.Match(clean, base); ok {
			return true
		}
		if ok, _ := filepath.Match(clean, rel); ok {
			return true
		}
	}
	return false
}

func loadCustomRules(path string) ([]rule, error) {
	var specs []CustomRuleSpec
	if err := contracts.ReadJSONFile(path, &specs); err != nil {
		return nil, err
	}
	out := make([]rule, 0, len(specs))
	for _, s := range specs {
		if s.ID == "" || s.Name == "" || s.Pattern == "" {
			return nil, fmt.Errorf("custom rule must specify id, name, and pattern")
		}
		re, err := regexp.Compile(s.Pattern)
		if err != nil {
			return nil, fmt.Errorf("invalid regex in rule %q: %w", s.ID, err)
		}
		var langs map[string]bool
		if len(s.Languages) > 0 {
			langs = make(map[string]bool, len(s.Languages))
			for _, l := range s.Languages {
				langs[strings.ToLower(strings.TrimSpace(l))] = true
			}
		}
		risk := s.Risk
		if risk == "" {
			risk = contracts.RiskMedium
		}
		conf := s.Confidence
		if conf <= 0 || conf > 1 {
			conf = 0.85
		}
		fam := s.Family
		if fam == "" {
			fam = s.Name
		}
		out = append(out, rule{
			ID:          s.ID,
			Name:        s.Name,
			Family:      fam,
			Primitive:   s.Primitive,
			ParamSet:    s.ParamSet,
			Curve:       s.Curve,
			KeySize:     s.KeySize,
			ClassicalSL: s.ClassicalSL,
			QuantumSL:   s.QuantumSL,
			Risk:        risk,
			Confidence:  conf,
			Remediation: s.Remediation,
			Languages:   langs,
			Pattern:     re,
			Custom:      true,
		})
	}
	return out, nil
}

// stripInlineComment removes trailing `// ...`, `/* ... */`, and (for python/config) `# ...` comments outside quotes.
func stripInlineComment(line, lang string) string {
	var quote byte
	escaped := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if escaped {
			escaped = false
			continue
		}
		if quote != 0 {
			if c == '\\' {
				escaped = true
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '"' || c == '\'' || c == '`' {
			quote = c
			continue
		}
		if i+1 < len(line) && line[i] == '/' && line[i+1] == '/' {
			return line[:i]
		}
		if i+1 < len(line) && line[i] == '/' && line[i+1] == '*' {
			if end := strings.Index(line[i+2:], "*/"); end >= 0 {
				return line[:i] + " " + line[i+2+end+2:]
			}
			return line[:i]
		}
		if c == '#' && (lang == "python" || lang == "config") {
			return line[:i]
		}
	}
	return line
}
