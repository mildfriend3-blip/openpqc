package bundle

import (
	"archive/zip"
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"strings"
)

type VerifyResult struct {
	Valid   bool     `json:"valid"`
	Checked int      `json:"checked"`
	Errors  []string `json:"errors,omitempty"`
}

// VerifyZipBundle verifies an OpenPQC offline air-gap bundle zip against its embedded SHA256SUMS manifest.
func VerifyZipBundle(zipPath string) VerifyResult {
	res := VerifyResult{Valid: true}
	fail := func(msg string) VerifyResult {
		res.Valid = false
		res.Errors = append(res.Errors, msg)
		return res
	}
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return fail("open bundle: " + err.Error())
	}
	defer zr.Close()

	files := map[string]*zip.File{}
	var sumsFile *zip.File
	for _, f := range zr.File {
		name := strings.TrimPrefix(strings.ReplaceAll(f.Name, "\\", "/"), "./")
		files[name] = f
		if strings.EqualFold(name, "SHA256SUMS") {
			sumsFile = f
		}
	}
	if sumsFile == nil {
		return fail("bundle missing SHA256SUMS manifest")
	}

	rc, err := sumsFile.Open()
	if err != nil {
		return fail("open SHA256SUMS: " + err.Error())
	}
	defer rc.Close()

	const (
		maxFileBytes  = 250 * 1024 * 1024
		maxTotalBytes = 1024 * 1024 * 1024
	)
	var totalRead int64
	sc := bufio.NewScanner(rc)
	for sc.Scan() {
		line := strings.TrimSpace(strings.TrimPrefix(sc.Text(), "\ufeff"))
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, "  ", 2)
		if len(parts) != 2 {
			return fail("malformed SHA256SUMS line: " + line)
		}
		want := strings.ToLower(strings.TrimSpace(parts[0]))
		rel := strings.TrimPrefix(strings.TrimSpace(parts[1]), "./")
		// Guard against zip-slip path traversal (SPEC-006).
		if strings.HasPrefix(rel, "/") || strings.Contains(rel, "..") || strings.Contains(rel, ":") {
			return fail("unsafe path in SHA256SUMS: " + rel)
		}
		zf, ok := files[rel]
		if !ok {
			return fail(fmt.Sprintf("listed file missing from bundle: %s", rel))
		}
		frc, err := zf.Open()
		if err != nil {
			return fail(fmt.Sprintf("open %s: %v", rel, err))
		}
		h := sha256.New()
		n, copyErr := io.Copy(h, io.LimitReader(frc, maxFileBytes+1))
		_ = frc.Close()
		if copyErr != nil {
			return fail(fmt.Sprintf("hash %s: %v", rel, copyErr))
		}
		if n > maxFileBytes {
			return fail(fmt.Sprintf("file exceeds max uncompressed limit (zip-bomb guard): %s", rel))
		}
		totalRead += n
		if totalRead > maxTotalBytes {
			return fail("bundle exceeds max total uncompressed limit (zip-bomb guard)")
		}
		got := hex.EncodeToString(h.Sum(nil))
		if got != want {
			return fail(fmt.Sprintf("checksum mismatch for %s: expected %s got %s", rel, want, got))
		}
		res.Checked++
	}
	if res.Checked == 0 {
		return fail("SHA256SUMS contained zero entries")
	}
	return res
}
