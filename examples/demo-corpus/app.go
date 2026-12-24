//go:build ignore

package demo

import (
	"crypto/md5"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
)

func legacyHash(b []byte) [16]byte {
	return md5.Sum(b)
}

func legacyKey() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, 1024)
}

func pqcKEM() ([]byte, []byte, error) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, nil, err
	}
	ss, ct := dk.EncapsulationKey().Encapsulate()
	return ss, ct, nil
}
