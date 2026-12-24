# OpenPQC Threat Model (SPEC-006)

## Protected Assets
- Cryptographic inventory integrity (CycloneDX 1.6 CBOM)
- Policy pack and waiver integrity (NIST IR 8547, CNSA 2.0, EU/UK profiles, org waivers)
- Evidence records (DSSE envelopes, in-toto statements, append-only transparency log)
- Signing keys and public trust roots
- CI/CD and Kubernetes admission gate decisions
- External plugin/adapter outputs

## Adversaries
1. **Careless developer**: commits weak crypto (RSA-1024, MD5, SHA-1, 3DES, RC4) or disables hybrid PQC.
2. **Malicious dependency**: introduces hidden legacy/weak crypto primitives or unexpected transitive crypto calls.
3. **Compromised CI runner**: attempts to alter CBOM, substitute policy packs, or silently pass failing gates.
4. **Forged evidence attacker**: crafts fake attestations, replays expired waivers, or truncates transparency log entries.
5. **Malicious external adapter**: emits malformed JSON, invalid severities, or attempts path traversal/code execution.

## Required Security Controls
- **Never read private key files by default**; detect `.key`/PEM private key headers purely via path/header prefix without loading, logging, or emitting key material.
- **Zero telemetry by default**: no outbound network calls in `scan`, `policy`, `evidence`, or `verify`.
- **Fail closed**: missing/unreadable targets, invalid policy, tampered hashes, or expired waivers return non-zero exit codes (`1–5`).
- **Offline independent verifier (`pqcverify`)**: verifies DSSE PAE signature, Ed25519 trust root, CBOM/policy/probe SHA-256 digests, waiver expiry, and transparency log hash chain with zero dependency on the platform.
- **External adapter isolation**: separate subprocess via versioned stdin/stdout JSON (`openpqc.adapter/v1`), strict timeout, output validation, and redaction of sensitive paths.
