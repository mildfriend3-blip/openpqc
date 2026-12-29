package bundle_test

import (
	"archive/zip"
	"os"
	"path/filepath"
	"testing"

	"github.com/openpqc/openpqc/internal/bundle"
	"github.com/openpqc/openpqc/internal/contracts"
)

func TestVerifyValidAndCorruptZipBundle(t *testing.T) {
	payload := []byte("openpqc-binary-content")
	sum := contracts.SHA256Hex(payload)

	writeBundle := func(name, manifest string) string {
		p := filepath.Join(t.TempDir(), name)
		f, _ := os.Create(p)
		zw := zip.NewWriter(f)
		w1, _ := zw.Create("bin/openpqc")
		_, _ = w1.Write(payload)
		w2, _ := zw.Create("SHA256SUMS")
		_, _ = w2.Write([]byte(manifest))
		_ = zw.Close()
		_ = f.Close()
		return p
	}

	good := writeBundle("good.zip", sum+"  bin/openpqc\n")
	if vr := bundle.VerifyZipBundle(good); !vr.Valid || vr.Checked != 1 {
		t.Fatalf("expected valid bundle, got %+v", vr)
	}

	bad := writeBundle("bad.zip", "0000000000000000000000000000000000000000000000000000000000000000  bin/openpqc\n")
	if vr := bundle.VerifyZipBundle(bad); vr.Valid {
		t.Fatal("expected corrupt checksum bundle to fail")
	}
}
