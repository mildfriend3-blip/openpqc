# Security Policy

## Supported Versions

| Version | Supported | Notes |
|---|---|---|
| `1.x` | Yes | Current GA release line |

## Reporting a Vulnerability

Please **do not** report security vulnerabilities in public GitHub issues.

- **Preferred:** Use GitHub Private Vulnerability Reporting under the repository **Security → Advisories** tab.
- **Email fallback:** Contact the maintainers at `mildfriend3@gmail.com` with subject `[OpenPQC Security]`.

Please include a clear reproduction test case, affected component (`pqcscan`, `pqcprobe`, `pqcpolicy`, `pqcgate`, `pqcevidence`, `pqcverify`, `webhook`, etc.), and expected vs. observed fail-closed behavior.

## Security Guarantees & Design Invariants (`SPEC-006`)

OpenPQC is built for high-assurance, air-gapped, and regulated post-quantum migration infrastructure:

1. **Zero Telemetry / Zero Unsolicited Egress:** `scan`, `policy`, `gate`, `evidence`, `verify`, `portfolio`, `conform`, and `bench` make zero outbound network calls. Only `probe` connects to explicitly specified targets (and supports `--allowlist` CIDR/domain restriction for controlled testbeds).
2. **Private Keys Are Never Read:** `pqcscan` skips symlinks, private-key extensions (`.key`, `.p12`, `.pfx`, `.jks`, `.keystore`), standard private-key filenames (`id_rsa`, `id_ed25519`, `id_ecdsa`, `id_dsa`), and inspects file headers to abort immediately on `PRIVATE KEY-----` PEM blocks without loading or logging key bytes.
3. **Fail-Closed Enforcement:** Missing inputs, invalid schemas, expired waivers, tampered transparency logs, corrupted air-gap bundles (including zip-slip and zip-bomb checks), and missing/failed Kubernetes admission evidence fail closed with deterministic non-zero exit codes (`1–5`).
4. **Minimal Offline Verifier:** `cmd/pqcverify` imports strictly `internal/contracts`, `internal/evidence`, and Go standard library packages so auditors and CERTs can verify Ed25519 DSSE envelopes independently.
5. **Approval-Gated Remediation:** OpenPQC never silently mutates production cryptography; `pqcgate --pr-plan` emits human-reviewable migration proposals.
