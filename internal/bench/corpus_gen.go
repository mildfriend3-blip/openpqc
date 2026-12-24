package bench

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/openpqc/openpqc/internal/contracts"
)

type repoTemplate struct {
	file    string
	content string
	family  string
}

// GenerateCorpus creates a labeled multi-language PQC-MigBench corpus of `count` synthetic repositories (e.g. 100 repos).
func GenerateCorpus(outDir string, count int) (string, error) {
	if count < 10 {
		count = 100
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return "", err
	}

	templates := []repoTemplate{
		{"main.go", "//go:build ignore\npackage svc\nimport \"crypto/md5\"\nfunc h(b []byte){ _ = md5.Sum(b) }\n", "MD5"},
		{"auth.go", "//go:build ignore\npackage svc\nimport \"crypto/rsa\"\nfunc k(){ rsa.GenerateKey(nil, 2048) }\n", "RSA"},
		{"pqc.go", "//go:build ignore\npackage svc\nimport \"crypto/mlkem\"\nfunc k(){ mlkem.GenerateKey768() }\n", "ML-KEM"},
		{"signer.go", "//go:build ignore\npackage svc\nimport \"crypto/ecdsa\"\nfunc s(){ ecdsa.Sign(nil, nil, nil) }\n", "ECDSA"},
		{"hash.py", "import hashlib\ndef d(x): return hashlib.sha1(x).hexdigest()\n", "SHA-1"},
		{"enc.py", "CIPHER = 'AES-256-GCM'\n", "AES"},
		{"jwt.js", "const crypto = require('crypto');\ncrypto.createHash('md5');\n", "MD5"},
		{"keys.js", "const crypto = require('crypto');\ncrypto.generateKeyPairSync('rsa', { modulusLength: 2048 });\n", "RSA"},
		{"Auth.java", "import java.security.KeyPairGenerator;\nclass A { void f() throws Exception { KeyPairGenerator.getInstance(\"RSA\"); } }\n", "RSA"},
		{"digest.c", "#include <openssl/evp.h>\nvoid f(void){ EVP_sha1(); }\n", "SHA-1"},
		{"sign.rs", "pub fn f(){ let _ = \"ed25519-dalek\"; }\n", "Ed25519"},
		{"pqc.rs", "pub fn f(){ let _ = \"ML-DSA-65\"; }\n", "ML-DSA"},
		{"nginx.conf", "server {\n  ssl_ecdh_curve X25519MLKEM768;\n}\n", "X25519MLKEM768"},
		{"sshd_config", "KexAlgorithms mlkem768x25519-sha256\n", "SSH"},
		{"ingress.yaml", "kind: Ingress\nmetadata:\n  annotations:\n    nginx.ingress.kubernetes.io/ssl-protocols: \"TLSv1.3\"\n", "TLS"},
	}

	var gt GroundTruth
	for i := 1; i <= count; i++ {
		repoName := fmt.Sprintf("repo-%03d", i)
		repoDir := filepath.Join(outDir, repoName)
		if err := os.MkdirAll(repoDir, 0o755); err != nil {
			return "", err
		}
		t1 := templates[(i-1)%len(templates)]
		t2 := templates[(i*3)%len(templates)]
		if t2.file == t1.file {
			t2 = templates[(i*3+1)%len(templates)]
		}
		if err := os.WriteFile(filepath.Join(repoDir, t1.file), []byte(t1.content), 0o644); err != nil {
			return "", err
		}
		if err := os.WriteFile(filepath.Join(repoDir, t2.file), []byte(t2.content), 0o644); err != nil {
			return "", err
		}
		// Add a comment decoy file in every 5th repo to test false-positive suppression!
		if i%5 == 0 {
			decoy := "// TODO: migrate away from md5.Sum and rsa.GenerateKey\n# hashlib.sha1 is deprecated\n"
			_ = os.WriteFile(filepath.Join(repoDir, "notes.go"), []byte("//go:build ignore\npackage notes\n"+decoy), 0o644)
		}
		gt.Items = append(gt.Items,
			GroundTruthItem{Location: repoName + "/" + t1.file, Family: t1.family},
			GroundTruthItem{Location: repoName + "/" + t2.file, Family: t2.family},
		)
	}
	gtPath := filepath.Join(outDir, "ground-truth.json")
	if err := contracts.WriteJSONFile(gtPath, gt); err != nil {
		return "", err
	}
	return gtPath, nil
}
