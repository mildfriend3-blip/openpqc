# SPEC-007: Probe & Conformance Report Schemas

## Probe Report (`probe-report.schema.json`)
Records controlled TLS, SSH-2.0, and IKEv2/IPsec endpoint observations:
- Reachability, latency, error (never silently swallowed)
- TLS version, cipher suite, negotiated key-exchange group (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, classical curves)
- Classical fallback & downgrade risk flags
- Peer certificate algorithm, key size, signature algorithm, expiry
- SSH banner, offered `kex_algorithms`, `server_host_key_algorithms`
- IKEv2 `SA_INIT` transform inspection (when probing UDP 500/4500)
- Optional baseline drift entries (`negotiatedGroup`, `tlsVersion`, `cipherSuite`, `certNotAfter`, `pqcHybridSupported`)

## Conformance Report (`conformance-report.schema.json`)
Records interop matrix, positive round-trips, KAT/seed determinism, and negative/adversarial checks with per-test ID, suite, category (`interop | positive | negative | fuzz`), status, duration, and detail.
