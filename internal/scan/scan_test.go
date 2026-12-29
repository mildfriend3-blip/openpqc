package scan_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/openpqc/openpqc/internal/contracts"
	"github.com/openpqc/openpqc/internal/scan"
)

func TestParallelScanDeterminismIgnoreAndCustomRules(t *testing.T) {
	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, "ignored_dir"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, ".openpqcignore"), []byte("ignored_dir/\n*_decoy.go\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "ignored_dir", "old.go"), []byte("package x\nimport \"crypto/md5\"\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "skip_decoy.go"), []byte("package x\nimport \"crypto/sha1\"\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "a.go"), []byte("package x\nimport \"crypto/md5\"\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "b.go"), []byte("package x\nvar _ = \"MYCORP_LEGACY_CIPHER\"\n"), 0o644)

	rulesFile := filepath.Join(dir, "custom-rules.json")
	_ = os.WriteFile(rulesFile, []byte(`[{"id":"CUSTOM-01","name":"MyCorpLegacy","family":"Legacy","primitive":"block-cipher","quantumRisk":"high","confidence":0.9,"pattern":"MYCORP_LEGACY_CIPHER","remediation":"Migrate to ML-KEM"}]`), 0o644)

	c1, err := scan.Scan(scan.Options{RootDir: dir, Workers: 1, RulesPath: rulesFile})
	if err != nil {
		t.Fatal(err)
	}
	c2, err := scan.Scan(scan.Options{RootDir: dir, Workers: 8, RulesPath: rulesFile})
	if err != nil {
		t.Fatal(err)
	}
	if len(c1.Components) != 2 || len(c2.Components) != 2 {
		t.Fatalf("expected 2 findings (ignored_dir + *_decoy excluded), got %d and %d", len(c1.Components), len(c2.Components))
	}
	for i := range c1.Components {
		if c1.Components[i].BOMRef != c2.Components[i].BOMRef || c1.Components[i].Name != c2.Components[i].Name {
			t.Fatalf("non-deterministic component at %d: %+v vs %+v", i, c1.Components[i], c2.Components[i])
		}
	}

	cFull, err := scan.Scan(scan.Options{RootDir: dir, NoIgnore: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(cFull.Components) != 3 {
		t.Fatalf("expected 3 findings with NoIgnore=true, got %d", len(cFull.Components))
	}
	if errs := contracts.ValidateCBOM(c1); len(errs) != 0 {
		t.Fatalf("invalid CBOM: %v", errs)
	}
}
