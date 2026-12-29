//go:build ignore

package service

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"regexp"
)

var decoyRegex = regexp.MustCompile(`md5\.New|sha1\.Sum|rsa\.GenerateKey\(rand\.Reader,\s*1024\)`)

func legacyKeyMultiline() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(
		rand.Reader,
		1024,
	)
}

func pqcTLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	}
}

func documentedException() {
	_ = decoyRegex.String()
	// Deprecated helper: sha1.Sum(nil) // openpqc:ignore
}
