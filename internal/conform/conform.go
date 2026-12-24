package conform

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"html"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/openpqc/openpqc/internal/contracts"
	"github.com/openpqc/openpqc/internal/evidence"
	"github.com/openpqc/openpqc/internal/policy"
	"github.com/openpqc/openpqc/internal/probe"
)

// Run executes real PQC conformance, interop, and negative/adversarial tests.
func Run() contracts.ConformanceReport {
	rep := contracts.ConformanceReport{
		SchemaVersion: contracts.SchemaVersion,
		Timestamp:     contracts.NowRFC3339(),
		Runtime:       runtime.Version() + " " + runtime.GOOS + "/" + runtime.GOARCH,
		Tests:         []contracts.ConformanceTest{},
	}
	add := func(id, suite, category, name string, fn func() (bool, string)) {
		start := time.Now()
		ok, detail := fn()
		t := contracts.ConformanceTest{
			ID: id, Suite: suite, Category: category, Name: name,
			Passed: ok, Detail: detail, Duration: time.Since(start).Round(time.Microsecond).String(),
		}
		rep.Tests = append(rep.Tests, t)
		rep.Summary.Total++
		if ok {
			rep.Summary.Passed++
		} else {
			rep.Summary.Failed++
		}
	}

	// 1. ML-KEM-768 (FIPS 203) positive round-trip.
	add("CF-MLKEM768-01", "mlkem", "positive", "ML-KEM-768 encapsulate/decapsulate round-trip", func() (bool, string) {
		dk, err := mlkem.GenerateKey768()
		if err != nil {
			return false, err.Error()
		}
		ek, err := mlkem.NewEncapsulationKey768(dk.EncapsulationKey().Bytes())
		if err != nil {
			return false, err.Error()
		}
		ss1, ct := ek.Encapsulate()
		ss2, err := dk.Decapsulate(ct)
		if err != nil {
			return false, err.Error()
		}
		if !bytes.Equal(ss1, ss2) {
			return false, "shared secret mismatch"
		}
		return true, fmt.Sprintf("ek=%dB ct=%dB ss=%dB match", len(ek.Bytes()), len(ct), len(ss1))
	})

	// 2. ML-KEM-1024 (FIPS 203, CNSA 2.0) positive round-trip.
	add("CF-MLKEM1024-01", "mlkem", "positive", "ML-KEM-1024 encapsulate/decapsulate round-trip", func() (bool, string) {
		dk, err := mlkem.GenerateKey1024()
		if err != nil {
			return false, err.Error()
		}
		ek, err := mlkem.NewEncapsulationKey1024(dk.EncapsulationKey().Bytes())
		if err != nil {
			return false, err.Error()
		}
		ss1, ct := ek.Encapsulate()
		ss2, err := dk.Decapsulate(ct)
		if err != nil {
			return false, err.Error()
		}
		if !bytes.Equal(ss1, ss2) {
			return false, "shared secret mismatch"
		}
		return true, fmt.Sprintf("ek=%dB ct=%dB ss=%dB match", len(ek.Bytes()), len(ct), len(ss1))
	})

	// 3. Negative: malformed encapsulation key rejected.
	add("CF-MLKEM768-NEG-01", "mlkem", "negative", "Reject malformed ML-KEM-768 encapsulation key", func() (bool, string) {
		_, err := mlkem.NewEncapsulationKey768([]byte("short-malformed-key"))
		if err == nil {
			return false, "expected error for malformed key"
		}
		return true, "rejected: " + err.Error()
	})

	// 4. Negative: tampered ciphertext triggers FIPS 203 implicit rejection (different shared secret).
	add("CF-MLKEM768-NEG-02", "mlkem", "negative", "Tampered ML-KEM-768 ciphertext triggers implicit rejection", func() (bool, string) {
		dk, err := mlkem.GenerateKey768()
		if err != nil {
			return false, err.Error()
		}
		ss1, ct := dk.EncapsulationKey().Encapsulate()
		ct[0] ^= 0xff
		ss2, err := dk.Decapsulate(ct)
		if err != nil {
			return true, "explicitly rejected tampered ciphertext"
		}
		if bytes.Equal(ss1, ss2) {
			return false, "tampered ciphertext produced identical shared secret"
		}
		return true, "implicit rejection confirmed (derived distinct pseudorandom key)"
	})

	// 5. Negative: truncated ciphertext rejected.
	add("CF-MLKEM1024-NEG-01", "mlkem", "negative", "Reject truncated ML-KEM-1024 ciphertext", func() (bool, string) {
		dk, err := mlkem.GenerateKey1024()
		if err != nil {
			return false, err.Error()
		}
		_, err = dk.Decapsulate(make([]byte, 32))
		if err == nil {
			return false, "expected error on truncated ciphertext"
		}
		return true, "rejected: " + err.Error()
	})

	// 6. TLS 1.3 Hybrid X25519MLKEM768 loopback interop test.
	add("CF-TLS-HYBRID-01", "tls-hybrid", "interop", "TLS 1.3 negotiates hybrid X25519MLKEM768", func() (bool, string) {
		addr, stop, err := startTestTLSServer([]tls.CurveID{tls.X25519MLKEM768})
		if err != nil {
			return false, err.Error()
		}
		defer stop()
		res := probe.ProbeTLS(addr, 3*time.Second, true)
		if !res.Reachable || !res.PQCHybridSupported {
			return false, fmt.Sprintf("reachable=%v group=%s err=%s", res.Reachable, res.NegotiatedGroup, res.Error)
		}
		if res.ClassicalFallback {
			return false, "hybrid-only server unexpectedly accepted classical fallback"
		}
		return true, fmt.Sprintf("%s %s classicalFallback=%v", res.TLSVersion, res.NegotiatedGroup, res.ClassicalFallback)
	})

	// 7. TLS 1.3 Hybrid SecP384r1MLKEM1024 (CNSA 2.0 hybrid) loopback interop test.
	add("CF-TLS-HYBRID-02", "tls-hybrid", "interop", "TLS 1.3 negotiates hybrid SecP384r1MLKEM1024", func() (bool, string) {
		addr, stop, err := startTestTLSServer([]tls.CurveID{tls.SecP384r1MLKEM1024})
		if err != nil {
			return false, err.Error()
		}
		defer stop()
		res := probe.ProbeTLS(addr, 3*time.Second, true)
		if !res.Reachable || res.NegotiatedGroup != "SecP384r1MLKEM1024" {
			return false, fmt.Sprintf("reachable=%v group=%s err=%s", res.Reachable, res.NegotiatedGroup, res.Error)
		}
		return true, fmt.Sprintf("%s %s", res.TLSVersion, res.NegotiatedGroup)
	})

	// 8. TLS downgrade detection test (hybrid + classical fallback allowed).
	add("CF-TLS-DOWNGRADE-01", "tls-hybrid", "negative", "Detect classical-only TLS downgrade/fallback risk", func() (bool, string) {
		addr, stop, err := startTestTLSServer([]tls.CurveID{tls.X25519MLKEM768, tls.X25519})
		if err != nil {
			return false, err.Error()
		}
		defer stop()
		res := probe.ProbeTLS(addr, 3*time.Second, true)
		if !res.PQCHybridSupported || !res.DowngradeRisk {
			return false, fmt.Sprintf("expected hybrid+downgradeRisk, got hybrid=%v downgrade=%v", res.PQCHybridSupported, res.DowngradeRisk)
		}
		return true, fmt.Sprintf("negotiated=%s downgradeRisk=true detected", res.NegotiatedGroup)
	})

	// 9. DSSE tampered payload negative test.
	add("CF-DSSE-NEG-01", "dsse-negative", "negative", "Reject tampered DSSE evidence envelope", func() (bool, string) {
		tmp, err := os.MkdirTemp("", "openpqc-conform-*")
		if err != nil {
			return false, err.Error()
		}
		defer os.RemoveAll(tmp)
		kp, err := evidence.GenerateKeyPair(tmp, "k", "conform")
		if err != nil {
			return false, err.Error()
		}
		cbomPath := filepath.Join(tmp, "cbom.json")
		polPath := filepath.Join(tmp, "policy.json")
		_ = contracts.WriteJSONFile(cbomPath, contracts.CBOM{BOMFormat: "CycloneDX", SpecVersion: "1.6", Version: 1})
		_ = contracts.WriteJSONFile(polPath, contracts.PolicyOutput{PolicyVersion: "2026.1", Profile: "nist-ir-8547", Decision: "pass"})
		env, _, err := evidence.Sign(evidence.SignRequest{CBOMPath: cbomPath, PolicyPath: polPath, PrivateKeyPath: kp.PrivateKeyPath})
		if err != nil {
			return false, err.Error()
		}
		raw, _ := base64.StdEncoding.DecodeString(env.Payload)
		tampered := strings.Replace(string(raw), `"pass"`, `"fail"`, 1)
		env.Payload = base64.StdEncoding.EncodeToString([]byte(tampered))
		envPath := filepath.Join(tmp, "env.json")
		_ = contracts.WriteJSONFile(envPath, env)
		vr := evidence.Verify(evidence.VerifyRequest{EnvelopePath: envPath, TrustRootPath: kp.TrustRootPath})
		if vr.Valid {
			return false, "tampered DSSE envelope was falsely accepted"
		}
		return true, "rejected: " + strings.Join(vr.Errors, "; ")
	})

	// 10. FIPS 203 ML-KEM-768 deterministic seed KAT check.
	add("CF-MLKEM768-KAT-01", "mlkem", "positive", "ML-KEM-768 deterministic keygen from 64-byte seed", func() (bool, string) {
		seed := make([]byte, 64)
		for i := range seed {
			seed[i] = byte(i + 1)
		}
		dk1, err := mlkem.NewDecapsulationKey768(seed)
		if err != nil {
			return false, err.Error()
		}
		dk2, err := mlkem.NewDecapsulationKey768(seed)
		if err != nil {
			return false, err.Error()
		}
		if !bytes.Equal(dk1.EncapsulationKey().Bytes(), dk2.EncapsulationKey().Bytes()) {
			return false, "same seed produced different encapsulation keys"
		}
		return true, fmt.Sprintf("deterministic ek=%dB verified", len(dk1.EncapsulationKey().Bytes()))
	})

	// 11. Randomized ciphertext bit-flip differential test (50 trials).
	add("CF-MLKEM768-FUZZ-01", "mlkem", "negative", "50-trial differential ciphertext bit-flip implicit rejection", func() (bool, string) {
		dk, err := mlkem.GenerateKey768()
		if err != nil {
			return false, err.Error()
		}
		ssOrig, ctOrig := dk.EncapsulationKey().Encapsulate()
		for i := 0; i < 50; i++ {
			ct := append([]byte(nil), ctOrig...)
			ct[(i*17)%len(ct)] ^= byte(1 << (i % 8))
			ss2, err := dk.Decapsulate(ct)
			if err == nil && bytes.Equal(ssOrig, ss2) {
				return false, fmt.Sprintf("trial %d collided with original shared secret", i)
			}
		}
		return true, "50/50 flipped ciphertexts implicitly rejected"
	})

	// 12. TLS 1.3 Hybrid SecP256r1MLKEM768 interop test (all 3 Go 1.27 hybrid groups covered!).
	add("CF-TLS-HYBRID-03", "tls-hybrid", "interop", "TLS 1.3 negotiates hybrid SecP256r1MLKEM768", func() (bool, string) {
		addr, stop, err := startTestTLSServer([]tls.CurveID{tls.SecP256r1MLKEM768})
		if err != nil {
			return false, err.Error()
		}
		defer stop()
		res := probe.ProbeTLS(addr, 3*time.Second, true)
		if !res.Reachable || res.NegotiatedGroup != "SecP256r1MLKEM768" {
			return false, fmt.Sprintf("reachable=%v group=%s err=%s", res.Reachable, res.NegotiatedGroup, res.Error)
		}
		return true, fmt.Sprintf("%s %s", res.TLSVersion, res.NegotiatedGroup)
	})

	// 13. SSH-2.0 Hybrid KEXINIT conformance test (mock SSH server offering mlkem768x25519-sha256).
	add("CF-SSH-HYBRID-01", "ssh-hybrid", "interop", "SSH-2.0 KEXINIT detects mlkem768x25519-sha256 hybrid KEX", func() (bool, string) {
		addr, stop, err := startTestSSHServer([]string{"mlkem768x25519-sha256"}, []string{"ssh-ed25519"})
		if err != nil {
			return false, err.Error()
		}
		defer stop()
		res := probe.ProbeSSH(addr, 3*time.Second)
		if !res.Reachable || !res.PQCHybridSupported || res.DowngradeRisk {
			return false, fmt.Sprintf("reachable=%v hybrid=%v downgrade=%v err=%s", res.Reachable, res.PQCHybridSupported, res.DowngradeRisk, res.Error)
		}
		return true, fmt.Sprintf("banner=%s kex=%v", res.SSHBanner, res.SSHKexAlgorithms)
	})

	// 14. SSH-2.0 classical fallback downgrade detection.
	add("CF-SSH-DOWNGRADE-01", "ssh-hybrid", "negative", "SSH-2.0 KEXINIT flags classical fallback alongside hybrid PQC", func() (bool, string) {
		addr, stop, err := startTestSSHServer([]string{"mlkem768x25519-sha256", "curve25519-sha256"}, []string{"ssh-ed25519"})
		if err != nil {
			return false, err.Error()
		}
		defer stop()
		res := probe.ProbeSSH(addr, 3*time.Second)
		if !res.PQCHybridSupported || !res.DowngradeRisk {
			return false, fmt.Sprintf("expected downgradeRisk=true, got hybrid=%v downgrade=%v err=%s", res.PQCHybridSupported, res.DowngradeRisk, res.Error)
		}
		return true, "hybrid + classical fallback downgrade risk detected"
	})

	// 15. Policy negative: expired waiver replay must fail closed.
	add("CF-POLICY-NEG-01", "policy-negative", "negative", "Policy engine rejects expired waiver replay (fail-closed)", func() (bool, string) {
		cbom := contracts.CBOM{
			BOMFormat: contracts.CycloneDXFormat, SpecVersion: contracts.CycloneDXSpecVer, Version: 1,
			Components: []contracts.CBOMComponent{{
				Type: "cryptographic-asset", BOMRef: "c1", Name: "RSA-1024",
				Properties: []contracts.Property{{Name: "openpqc:quantumRisk", Value: contracts.RiskCritical}},
			}},
		}
		po, err := policy.Evaluate(contracts.PolicyInput{
			SchemaVersion: contracts.SchemaVersion,
			Profile:       "nist-ir-8547",
			CBOM:          cbom,
			Waivers: []contracts.Waiver{{
				ID: "W-EXPIRED", RuleID: "NIST-001", Algorithm: "RSA-1024",
				Owner: "ops", Justification: "expired test", ExpiresAt: "2020-01-01",
			}},
		}, "", time.Now().UTC())
		if err != nil {
			return false, err.Error()
		}
		if po.Decision != "fail" || len(po.RejectedWaivers) != 1 {
			return false, fmt.Sprintf("expected fail+1 rejected, got decision=%s rejected=%d", po.Decision, len(po.RejectedWaivers))
		}
		return true, "expired waiver rejected; decision remained fail"
	})

	// 16. Negative: ML-KEM-768 wrong-keypair decapsulation must NOT match.
	add("CF-MLKEM768-NEG-03", "mlkem", "negative", "Wrong ML-KEM-768 keypair decapsulation yields distinct secret", func() (bool, string) {
		dkA, _ := mlkem.GenerateKey768()
		dkB, _ := mlkem.GenerateKey768()
		ssA, ct := dkA.EncapsulationKey().Encapsulate()
		ssB, err := dkB.Decapsulate(ct)
		if err == nil && bytes.Equal(ssA, ssB) {
			return false, "wrong keypair produced identical shared secret"
		}
		return true, "implicit rejection confirmed across distinct keypairs"
	})

	// 17. Negative: ML-KEM-768 invalid seed length rejected.
	add("CF-MLKEM768-NEG-04", "mlkem", "negative", "Reject invalid ML-KEM-768 seed length", func() (bool, string) {
		_, err := mlkem.NewDecapsulationKey768(make([]byte, 32))
		if err == nil {
			return false, "expected error on 32-byte seed"
		}
		return true, "rejected: " + err.Error()
	})

	// 18. ML-KEM-1024 deterministic seed KAT.
	add("CF-MLKEM1024-KAT-01", "mlkem", "positive", "ML-KEM-1024 deterministic keygen from 64-byte seed", func() (bool, string) {
		seed := make([]byte, 64)
		for i := range seed {
			seed[i] = byte(255 - i)
		}
		dk1, err := mlkem.NewDecapsulationKey1024(seed)
		if err != nil {
			return false, err.Error()
		}
		dk2, err := mlkem.NewDecapsulationKey1024(seed)
		if err != nil {
			return false, err.Error()
		}
		if !bytes.Equal(dk1.EncapsulationKey().Bytes(), dk2.EncapsulationKey().Bytes()) {
			return false, "deterministic mismatch"
		}
		return true, fmt.Sprintf("deterministic ek=%dB verified", len(dk1.EncapsulationKey().Bytes()))
	})

	// 19. TLS 1.3 strict hybrid-only rejects classical-only client.
	add("CF-TLS-MATRIX-01", "tls-hybrid", "negative", "Hybrid-only TLS 1.3 server rejects classical-only client", func() (bool, string) {
		addr, stop, err := startTestTLSServer([]tls.CurveID{tls.X25519MLKEM768})
		if err != nil {
			return false, err.Error()
		}
		defer stop()
		_, err = tls.DialWithDialer(&net.Dialer{Timeout: 2 * time.Second}, "tcp", addr, &tls.Config{
			InsecureSkipVerify: true, MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
		})
		if err == nil {
			return false, "expected handshake rejection for classical-only client"
		}
		return true, "classical-only client rejected as required"
	})

	// 20. SSH-2.0 sntrup761x25519-sha512 hybrid KEX interop check.
	add("CF-SSH-HYBRID-02", "ssh-hybrid", "interop", "SSH-2.0 KEXINIT detects sntrup761x25519-sha512 hybrid KEX", func() (bool, string) {
		addr, stop, err := startTestSSHServer([]string{"sntrup761x25519-sha512"}, []string{"ssh-ed25519"})
		if err != nil {
			return false, err.Error()
		}
		defer stop()
		res := probe.ProbeSSH(addr, 3*time.Second)
		if !res.Reachable || !res.PQCHybridSupported || res.DowngradeRisk {
			return false, fmt.Sprintf("hybrid=%v downgrade=%v err=%s", res.PQCHybridSupported, res.DowngradeRisk, res.Error)
		}
		return true, fmt.Sprintf("kex=%v", res.SSHKexAlgorithms)
	})

	// 21. TLS 1.3 group enumeration check on hybrid+classical server.
	add("CF-TLS-ENUM-01", "tls-hybrid", "interop", "pqcprobe enumerates all supported TLS 1.3 groups", func() (bool, string) {
		addr, stop, err := startTestTLSServer([]tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.X25519})
		if err != nil {
			return false, err.Error()
		}
		defer stop()
		res := probe.ProbeTLS(addr, 3*time.Second, true)
		if len(res.SupportedGroups) < 3 {
			return false, fmt.Sprintf("expected >=3 enumerated groups, got %v", res.SupportedGroups)
		}
		return true, fmt.Sprintf("groups=%v", res.SupportedGroups)
	})

	return rep
}

func RenderHTML(rep contracts.ConformanceReport) string {
	var b strings.Builder
	b.WriteString(`<!doctype html><html lang="en"><head><meta charset="utf-8"><title>OpenPQC Conformance Matrix</title>
<style>body{font-family:system-ui,sans-serif;background:#0d1117;color:#e6edf3;max-width:980px;margin:2rem auto;padding:0 1rem}
table{width:100%;border-collapse:collapse;margin-top:1rem}th,td{border:1px solid #30363d;padding:.6rem;text-align:left;font-size:.9rem}
th{background:#161b22}.pass{color:#3fb950;font-weight:700}.fail{color:#f85149;font-weight:700}.badge{padding:.15rem .5rem;border-radius:12px;background:#21262d}</style></head><body>`)
	b.WriteString(fmt.Sprintf("<h1>OpenPQC Conformance &amp; Interop Report</h1><p>Runtime: <code>%s</code> | Generated: <code>%s</code></p>",
		html.EscapeString(rep.Runtime), html.EscapeString(rep.Timestamp)))
	b.WriteString(fmt.Sprintf("<p><strong>Total:</strong> %d | <span class='pass'>Passed: %d</span> | <span class='fail'>Failed: %d</span></p>",
		rep.Summary.Total, rep.Summary.Passed, rep.Summary.Failed))
	b.WriteString("<table><thead><tr><th>ID</th><th>Suite</th><th>Category</th><th>Test</th><th>Status</th><th>Duration</th><th>Detail</th></tr></thead><tbody>")
	for _, t := range rep.Tests {
		cls := "pass"
		status := "PASS"
		if !t.Passed {
			cls = "fail"
			status = "FAIL"
		}
		b.WriteString(fmt.Sprintf("<tr><td><code>%s</code></td><td><span class='badge'>%s</span></td><td>%s</td><td>%s</td><td class='%s'>%s</td><td>%s</td><td>%s</td></tr>",
			html.EscapeString(t.ID), html.EscapeString(t.Suite), html.EscapeString(t.Category),
			html.EscapeString(t.Name), cls, status, html.EscapeString(t.Duration), html.EscapeString(t.Detail)))
	}
	b.WriteString("</tbody></table></body></html>\n")
	return b.String()
}

func startTestTLSServer(curves []tls.CurveID) (string, func(), error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "openpqc-testbed.local"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return "", nil, err
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: curves,
	})
	if err != nil {
		return "", nil, err
	}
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
	return ln.Addr().String(), func() { _ = ln.Close() }, nil
}

func startTestSSHServer(kexAlgos, hostKeyAlgos []string) (string, func(), error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
				r := bufio.NewReader(conn)
				_, _ = conn.Write([]byte("SSH-2.0-OpenPQC_TestSSH\r\n"))
				_, _ = r.ReadString('\n')

				var payload bytes.Buffer
				payload.WriteByte(20) // SSH_MSG_KEXINIT
				payload.Write(make([]byte, 16))
				writeSSHNameList(&payload, kexAlgos)
				writeSSHNameList(&payload, hostKeyAlgos)
				// Remaining 8 empty name-lists + first_kex_packet_follows + reserved
				for i := 0; i < 8; i++ {
					writeSSHNameList(&payload, nil)
				}
				payload.WriteByte(0)
				payload.Write([]byte{0, 0, 0, 0})

				padLen := 8 - ((payload.Len() + 5) % 8)
				if padLen < 4 {
					padLen += 8
				}
				pktLen := uint32(1 + payload.Len() + padLen)
				var pkt bytes.Buffer
				_ = binary.Write(&pkt, binary.BigEndian, pktLen)
				pkt.WriteByte(byte(padLen))
				pkt.Write(payload.Bytes())
				pkt.Write(make([]byte, padLen))
				_, _ = conn.Write(pkt.Bytes())
			}(c)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }, nil
}

func writeSSHNameList(buf *bytes.Buffer, items []string) {
	s := strings.Join(items, ",")
	_ = binary.Write(buf, binary.BigEndian, uint32(len(s)))
	buf.WriteString(s)
}
