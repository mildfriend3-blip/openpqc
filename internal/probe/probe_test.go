package probe_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/openpqc/openpqc/internal/probe"
)

func TestConcurrentProbeOrderingAndTargetsFile(t *testing.T) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "probe-unit.local"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				if tc, ok := conn.(*tls.Conn); ok {
					_ = tc.Handshake()
				}
			}(c)
		}
	}()

	tf := filepath.Join(t.TempDir(), "targets.txt")
	_ = os.WriteFile(tf, []byte("# comment\n"+ln.Addr().String()+"\nblocked.example:443\n"), 0o644)
	targets, err := probe.ReadTargetsFile(tf)
	if err != nil || len(targets) != 2 {
		t.Fatalf("ReadTargetsFile failed: targets=%v err=%v", targets, err)
	}

	rep := probe.Run(probe.Options{
		Targets:            targets,
		Concurrency:        4,
		InsecureSkipVerify: true,
		Allowlist:          []string{"127.0.0.1"},
		Timeout:            2 * time.Second,
	})
	if len(rep.Results) != 2 {
		t.Fatalf("expected 2 results, got %d", len(rep.Results))
	}
	if !rep.Results[0].Reachable || !rep.Results[0].PQCHybridSupported {
		t.Fatalf("expected hybrid PQC on result[0], got %+v", rep.Results[0])
	}
	if rep.Results[1].Reachable || rep.Results[1].Target != "blocked.example:443" {
		t.Fatalf("expected allowlist block on result[1], got %+v", rep.Results[1])
	}
}
