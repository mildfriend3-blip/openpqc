package probe

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/openpqc/openpqc/internal/contracts"
)

type Options struct {
	Targets            []string
	Protocol           string // auto, tls, ssh, ikev2
	Timeout            time.Duration
	InsecureSkipVerify bool
	RateLimitDelay     time.Duration
	Concurrency        int      // bounded parallel probes (0 = default 8)
	Allowlist          []string // optional controlled testbed allowlist (host/IP/suffix/CIDR)
	Baseline           *contracts.ProbeReport
}

// ReadTargetsFile reads newline-delimited host:port targets (ignoring blanks and # comments).
func ReadTargetsFile(path string) ([]string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	return out, nil
}

func Run(opts Options) contracts.ProbeReport {
	if opts.Timeout <= 0 {
		opts.Timeout = 5 * time.Second
	}
	conc := opts.Concurrency
	if conc <= 0 {
		conc = 8
	}
	if conc > 64 {
		conc = 64
	}
	if len(opts.Targets) > 0 && conc > len(opts.Targets) {
		conc = len(opts.Targets)
	}
	report := contracts.ProbeReport{
		SchemaVersion: contracts.SchemaVersion,
		Timestamp:     contracts.NowRFC3339(),
		Results:       make([]contracts.ProbeResult, len(opts.Targets)),
	}
	if len(opts.Targets) > 0 {
		sem := make(chan struct{}, conc)
		var wg sync.WaitGroup
		for i, target := range opts.Targets {
			wg.Add(1)
			go func(idx int, tgt string) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				if idx > 0 && opts.RateLimitDelay > 0 {
					time.Sleep(opts.RateLimitDelay)
				}
				if len(opts.Allowlist) > 0 && !targetAllowed(tgt, opts.Allowlist) {
					report.Results[idx] = contracts.ProbeResult{
						Target:      tgt,
						Protocol:    opts.Protocol,
						Reachable:   false,
						Error:       "target rejected by controlled-testbed allowlist",
						QuantumRisk: contracts.RiskUnknown,
					}
					return
				}
				proto := strings.ToLower(opts.Protocol)
				if proto == "" || proto == "auto" {
					switch {
					case strings.HasSuffix(tgt, ":22"):
						proto = "ssh"
					case strings.HasSuffix(tgt, ":500") || strings.HasSuffix(tgt, ":4500"):
						proto = "ikev2"
					default:
						proto = "tls"
					}
				}
				switch proto {
				case "ssh":
					report.Results[idx] = ProbeSSH(tgt, opts.Timeout)
				case "ikev2":
					report.Results[idx] = ProbeIKEv2(tgt, opts.Timeout)
				default:
					report.Results[idx] = ProbeTLS(tgt, opts.Timeout, opts.InsecureSkipVerify)
				}
			}(i, target)
		}
		wg.Wait()
	}
	if opts.Baseline != nil {
		report.Drift = CompareDrift(*opts.Baseline, report)
	}
	return report
}

func ProbeTLS(target string, timeout time.Duration, insecureSkipVerify bool) contracts.ProbeResult {
	res := contracts.ProbeResult{
		Target:   target,
		Protocol: "tls",
	}
	if !strings.Contains(target, ":") {
		target += ":443"
		res.Target = target
	}
	start := time.Now()
	dialer := &net.Dialer{Timeout: timeout}

	// Pass 1: Hybrid PQC preferred (Go 1.27 includes X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024).
	hybridCfg := &tls.Config{
		InsecureSkipVerify: insecureSkipVerify,
		MinVersion:         tls.VersionTLS10,
	}
	conn, err := tls.DialWithDialer(dialer, "tcp", target, hybridCfg)
	if err != nil {
		res.Error = err.Error()
		res.QuantumRisk = contracts.RiskUnknown
		res.LatencyMs = time.Since(start).Milliseconds()
		return res
	}
	state := conn.ConnectionState()
	_ = conn.Close()

	res.Reachable = true
	res.TLSVersion = tlsVersionName(state.Version)
	res.CipherSuite = tls.CipherSuiteName(state.CipherSuite)
	res.NegotiatedGroup = curveIDName(state.CurveID)
	res.PQCHybridSupported = isPQCHybridGroup(state.CurveID)

	if len(state.PeerCertificates) > 0 {
		cert := state.PeerCertificates[0]
		res.CertSubject = cert.Subject.CommonName
		res.CertSigAlgorithm = cert.SignatureAlgorithm.String()
		res.CertNotAfter = cert.NotAfter.UTC().Format(time.RFC3339)
		switch pub := cert.PublicKey.(type) {
		case *rsa.PublicKey:
			res.CertKeyAlgo = "RSA"
			res.CertKeySize = pub.N.BitLen()
		case *ecdsa.PublicKey:
			res.CertKeyAlgo = "ECDSA"
			res.CertKeySize = pub.Curve.Params().BitSize
		case ed25519.PublicKey:
			res.CertKeyAlgo = "Ed25519"
			res.CertKeySize = 256
		default:
			res.CertKeyAlgo = cert.PublicKeyAlgorithm.String()
		}
		var certWarns []string
		sigLower := strings.ToLower(res.CertSigAlgorithm)
		if strings.Contains(sigLower, "sha1") || strings.Contains(sigLower, "md5") {
			certWarns = append(certWarns, "weak cert signature "+res.CertSigAlgorithm)
		}
		if res.CertKeyAlgo == "RSA" && res.CertKeySize < 2048 {
			certWarns = append(certWarns, fmt.Sprintf("weak RSA-%d cert key", res.CertKeySize))
		}
		if time.Until(cert.NotAfter) < 30*24*time.Hour {
			certWarns = append(certWarns, "certificate expires in <30 days")
		}
		if len(certWarns) > 0 {
			res.CertWarning = strings.Join(certWarns, "; ")
		}
	}

	// Enumerate per-group support (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, X25519, P-256, P-384).
	for _, g := range []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, tls.X25519, tls.CurveP256, tls.CurveP384} {
		gCfg := &tls.Config{
			InsecureSkipVerify: insecureSkipVerify,
			MinVersion:         tls.VersionTLS13,
			CurvePreferences:   []tls.CurveID{g},
		}
		if gc, err := tls.DialWithDialer(dialer, "tcp", target, gCfg); err == nil {
			gs := gc.ConnectionState()
			_ = gc.Close()
			if gs.CurveID == g {
				res.SupportedGroups = append(res.SupportedGroups, curveIDName(g))
			}
		}
	}

	// Pass 2: Check whether server accepts classical-only fallback (downgrade check).
	classicalCfg := &tls.Config{
		InsecureSkipVerify: insecureSkipVerify,
		MinVersion:         tls.VersionTLS10,
		CurvePreferences:   []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384},
	}
	if cc, err := tls.DialWithDialer(dialer, "tcp", target, classicalCfg); err == nil {
		res.ClassicalFallback = true
		cState := cc.ConnectionState()
		_ = cc.Close()
		if res.PQCHybridSupported && !isPQCHybridGroup(cState.CurveID) {
			res.DowngradeRisk = true
		}
	}

	res.LatencyMs = time.Since(start).Milliseconds()
	switch {
	case state.Version < tls.VersionTLS12:
		res.QuantumRisk = contracts.RiskCritical
		res.Remediation = "Disable TLS 1.0/1.1 immediately; enforce TLS 1.3 with X25519MLKEM768."
	case res.PQCHybridSupported && res.DowngradeRisk:
		res.QuantumRisk = contracts.RiskHybrid
		res.Remediation = "Hybrid PQC active, but classical-only fallback succeeded. Enforce hybrid-only when clients support it."
	case res.PQCHybridSupported:
		res.QuantumRisk = contracts.RiskSafe
		res.Remediation = "Hybrid PQC negotiated and classical-only fallback rejected."
	default:
		res.QuantumRisk = contracts.RiskHigh
		res.Remediation = "Enable hybrid PQC TLS 1.3 key exchange (X25519MLKEM768 / SecP256r1MLKEM768)."
	}
	return res
}

// ProbeSSH performs a safe TCP SSH-2.0 banner + SSH_MSG_KEXINIT read (no auth attempted).
func ProbeSSH(target string, timeout time.Duration) contracts.ProbeResult {
	res := contracts.ProbeResult{
		Target:   target,
		Protocol: "ssh",
	}
	if !strings.Contains(target, ":") {
		target += ":22"
		res.Target = target
	}
	start := time.Now()
	conn, err := net.DialTimeout("tcp", target, timeout)
	if err != nil {
		res.Error = err.Error()
		res.QuantumRisk = contracts.RiskUnknown
		res.LatencyMs = time.Since(start).Milliseconds()
		return res
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	res.Reachable = true

	// Send client identification string.
	_, _ = conn.Write([]byte("SSH-2.0-OpenPQC_1.0\r\n"))
	r := bufio.NewReader(conn)
	banner, err := r.ReadString('\n')
	if err != nil {
		res.Error = "failed reading SSH banner: " + err.Error()
		res.QuantumRisk = contracts.RiskUnknown
		res.LatencyMs = time.Since(start).Milliseconds()
		return res
	}
	res.SSHBanner = strings.TrimSpace(banner)

	// Read binary packet header (4-byte length + 1-byte padding length).
	hdr := make([]byte, 5)
	if _, err := io.ReadFull(r, hdr); err != nil {
		res.Error = "failed reading SSH KEXINIT header: " + err.Error()
		res.LatencyMs = time.Since(start).Milliseconds()
		return res
	}
	pktLen := binary.BigEndian.Uint32(hdr[:4])
	padLen := int(hdr[4])
	if pktLen > 65536 || int(pktLen) <= padLen+17 {
		res.Error = "invalid SSH packet length"
		res.LatencyMs = time.Since(start).Milliseconds()
		return res
	}
	body := make([]byte, int(pktLen)-1)
	if _, err := io.ReadFull(r, body); err != nil {
		res.Error = "failed reading SSH KEXINIT body: " + err.Error()
		res.LatencyMs = time.Since(start).Milliseconds()
		return res
	}
	payload := body[:len(body)-padLen]
	// SSH_MSG_KEXINIT = 20, followed by 16-byte cookie.
	if len(payload) < 17 || payload[0] != 20 {
		res.Error = "unexpected SSH message type"
		res.LatencyMs = time.Since(start).Milliseconds()
		return res
	}
	pos := 17
	kexStr, next, ok := readSSHString(payload, pos)
	if ok {
		res.SSHKexAlgorithms = splitNonEmpty(kexStr)
		pos = next
	}
	hostKeyStr, _, ok := readSSHString(payload, pos)
	if ok {
		res.SSHHostKeyAlgos = splitNonEmpty(hostKeyStr)
	}

	hasHybrid := false
	hasClassical := false
	for _, a := range res.SSHKexAlgorithms {
		la := strings.ToLower(a)
		if strings.Contains(la, "mlkem768x25519") || strings.Contains(la, "sntrup761x25519") {
			hasHybrid = true
		} else {
			hasClassical = true
		}
	}
	res.PQCHybridSupported = hasHybrid
	res.ClassicalFallback = hasClassical
	res.DowngradeRisk = hasHybrid && hasClassical
	res.LatencyMs = time.Since(start).Milliseconds()

	switch {
	case hasHybrid && !hasClassical:
		res.QuantumRisk = contracts.RiskSafe
		res.Remediation = "PQC-hybrid SSH key exchange only."
	case hasHybrid:
		res.QuantumRisk = contracts.RiskHybrid
		res.Remediation = "Hybrid PQC SSH KEX supported, but classical KEX fallback remains enabled."
	default:
		res.QuantumRisk = contracts.RiskHigh
		res.Remediation = "Upgrade OpenSSH and prioritize mlkem768x25519-sha256 or sntrup761x25519-sha512."
	}
	return res
}

// ProbeIKEv2 sends a minimal RFC 7296 IKE_SA_INIT header probe over UDP (no auth/state) to test reachability and detect response version.
func ProbeIKEv2(target string, timeout time.Duration) contracts.ProbeResult {
	res := contracts.ProbeResult{
		Target:   target,
		Protocol: "ikev2",
	}
	if !strings.Contains(target, ":") {
		target += ":500"
		res.Target = target
	}
	start := time.Now()
	conn, err := net.DialTimeout("udp", target, timeout)
	if err != nil {
		res.Error = err.Error()
		res.QuantumRisk = contracts.RiskUnknown
		res.LatencyMs = time.Since(start).Milliseconds()
		return res
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	// Minimal 28-byte IKEv2 header (Initiator SPI, Responder SPI=0, NextPayload=0, Version=0x20, ExchangeType=34 IKE_SA_INIT, Flags=0x08 Initiator, MsgID=0, Len=28).
	pkt := make([]byte, 28)
	copy(pkt[0:8], []byte{0x4f, 0x50, 0x51, 0x43, 0x00, 0x01, 0x02, 0x03})
	pkt[17] = 0x20 // IKEv2
	pkt[18] = 34   // IKE_SA_INIT
	pkt[19] = 0x08 // Initiator flag
	binary.BigEndian.PutUint32(pkt[24:28], uint32(len(pkt)))
	if _, err := conn.Write(pkt); err != nil {
		res.Error = err.Error()
		res.QuantumRisk = contracts.RiskUnknown
		res.LatencyMs = time.Since(start).Milliseconds()
		return res
	}
	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	res.LatencyMs = time.Since(start).Milliseconds()
	if err != nil {
		res.Error = "no IKEv2 response: " + err.Error()
		res.QuantumRisk = contracts.RiskUnknown
		return res
	}
	res.Reachable = true
	if n >= 28 && buf[17] == 0x20 {
		res.TLSVersion = "IKEv2"
		res.QuantumRisk = contracts.RiskMedium
		res.Remediation = "Verify RFC 9370 multiple key exchanges (ML-KEM / hybrid PQC) in IKEv2 SA proposals."
	} else {
		res.TLSVersion = "IKE-unknown"
		res.QuantumRisk = contracts.RiskHigh
		res.Remediation = "Upgrade IPsec/IKE endpoint to IKEv2 with RFC 9370 PQC hybrid key exchange."
	}
	return res
}

func targetAllowed(target string, allowlist []string) bool {
	host, _, err := net.SplitHostPort(target)
	if err != nil {
		host = target
	}
	host = strings.ToLower(strings.TrimSpace(host))
	for _, a := range allowlist {
		a = strings.ToLower(strings.TrimSpace(a))
		if a == "" {
			continue
		}
		if host == a || strings.HasSuffix(host, "."+a) || (a == "localhost" && (host == "127.0.0.1" || host == "::1")) {
			return true
		}
		if _, cidr, err := net.ParseCIDR(a); err == nil {
			if ip := net.ParseIP(host); ip != nil && cidr.Contains(ip) {
				return true
			}
		}
	}
	return false
}

func CompareDrift(baseline, current contracts.ProbeReport) []contracts.DriftItem {
	baseMap := map[string]contracts.ProbeResult{}
	for _, r := range baseline.Results {
		baseMap[r.Target] = r
	}
	var drift []contracts.DriftItem
	for _, c := range current.Results {
		b, ok := baseMap[c.Target]
		if !ok {
			continue
		}
		if b.NegotiatedGroup != c.NegotiatedGroup {
			sev := "warning"
			if b.PQCHybridSupported && !c.PQCHybridSupported {
				sev = "error"
			}
			drift = append(drift, contracts.DriftItem{
				Target: c.Target, Field: "negotiatedGroup",
				Baseline: b.NegotiatedGroup, Current: c.NegotiatedGroup, Severity: sev,
			})
		}
		if b.TLSVersion != c.TLSVersion {
			drift = append(drift, contracts.DriftItem{
				Target: c.Target, Field: "tlsVersion",
				Baseline: b.TLSVersion, Current: c.TLSVersion, Severity: "warning",
			})
		}
		if b.CipherSuite != c.CipherSuite {
			drift = append(drift, contracts.DriftItem{
				Target: c.Target, Field: "cipherSuite",
				Baseline: b.CipherSuite, Current: c.CipherSuite, Severity: "warning",
			})
		}
		if b.CertNotAfter != c.CertNotAfter {
			drift = append(drift, contracts.DriftItem{
				Target: c.Target, Field: "certNotAfter",
				Baseline: b.CertNotAfter, Current: c.CertNotAfter, Severity: "info",
			})
		}
		if b.PQCHybridSupported != c.PQCHybridSupported {
			drift = append(drift, contracts.DriftItem{
				Target: c.Target, Field: "pqcHybridSupported",
				Baseline: fmt.Sprint(b.PQCHybridSupported), Current: fmt.Sprint(c.PQCHybridSupported), Severity: "error",
			})
		}
	}
	return drift
}

func readSSHString(buf []byte, pos int) (string, int, bool) {
	if pos+4 > len(buf) {
		return "", pos, false
	}
	l := int(binary.BigEndian.Uint32(buf[pos : pos+4]))
	pos += 4
	if l < 0 || pos+l > len(buf) {
		return "", pos, false
	}
	return string(buf[pos : pos+l]), pos + l, true
}

func splitNonEmpty(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLSv1.3"
	case tls.VersionTLS12:
		return "TLSv1.2"
	case tls.VersionTLS11:
		return "TLSv1.1"
	case tls.VersionTLS10:
		return "TLSv1.0"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

func curveIDName(id tls.CurveID) string {
	switch id {
	case tls.X25519MLKEM768:
		return "X25519MLKEM768"
	case tls.SecP256r1MLKEM768:
		return "SecP256r1MLKEM768"
	case tls.SecP384r1MLKEM1024:
		return "SecP384r1MLKEM1024"
	case tls.X25519:
		return "X25519"
	case tls.CurveP256:
		return "P-256"
	case tls.CurveP384:
		return "P-384"
	case tls.CurveP521:
		return "P-521"
	case 0:
		return "none"
	default:
		return fmt.Sprintf("0x%04x", uint16(id))
	}
}

func isPQCHybridGroup(id tls.CurveID) bool {
	return id == tls.X25519MLKEM768 || id == tls.SecP256r1MLKEM768 || id == tls.SecP384r1MLKEM1024
}
