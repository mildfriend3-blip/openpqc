# OpenPQC — Open Post-Quantum Migration Infrastructure (v1.0.0)

Make post-quantum cryptography (PQC) migration **measurable, automatable, verifiable, and vendor-neutral** — from source code and X.509 certificates to TLS/SSH endpoints, CI/CD gates, Kubernetes admission, and offline air-gapped audit.

Built in **Go 1.27** with **zero external dependencies** and **native FIPS 203 ML-KEM-768/1024 + hybrid TLS 1.3 (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`)**.

## Architecture

```text
Discovery / Inventory (pqcscan)  ──►  CycloneDX 1.6 CBOM + Crypto Dependency Graph
Runtime Probing (pqcprobe)       ──►  TLS/SSH Hybrid PQC, Downgrade & Drift Report
                                              │
                                              ▼
Policy & Migration Planner (pqcpolicy) — NIST IR 8547 · CNSA 2.0 · EU/UK · Waivers · SARIF 2.1.0
                                              │
                    ┌─────────────────────────┼─────────────────────────┐
                    ▼                         ▼                         ▼
         CI/CD & K8s Gate (pqcgate)   Conformance Lab (pqcconform)   Evidence & Audit (pqcevidence)
         Exit 0–5 · GitHub/GitLab     ML-KEM-768/1024 · TLS Hybrid   DSSE v1 · in-toto v1 · Ed25519
         Jenkins · K8s Webhook        Negative Tests · HTML Matrix   Append-Only TLog · pqcverify
                                              │
                                              ▼
                          Benchmark Harness (pqcbench / PQC-MigBench)
                          Precision · Recall · F1 · Downgrade · Tamper Rejection
```

## Components (independently adoptable binaries + unified `openpqc` CLI)

| Binary | Purpose |
|---|---|
| `openpqc` | Unified CLI (`scan`, `probe`, `policy`, `gate`, `keygen`, `evidence`, `verify`, `conform`, `bench`, `webhook`) |
| `pqcscan` | Source (Go, Java, Python, JS/TS, C/C++, Rust), config (nginx, OpenSSL, SSH, K8s, cloud TLS), X.509 cert, optional binary inspection, and external adapter (`openpqc.adapter/v1`) → CycloneDX 1.6 CBOM |
| `pqcprobe` | Live TLS 1.3 hybrid PQC + downgrade check, raw SSH-2.0 `KEXINIT` parser, and baseline drift detection |
| `pqcpolicy` | NIST IR 8547, CNSA 2.0, EU/UK, and custom policy engine, waiver expiry checks, risk scoring, migration planner, SARIF 2.1.0, optional `opa eval` cross-check |
| `pqcgate` | Fail-closed CI gate (exit codes `0–5`), approval-gated migration PR proposal, K8s `ValidatingAdmissionWebhook` |
| `pqcevidence` | Ed25519 DSSE v1 + in-toto v1 (`migration-evidence/v1`) signer, evidence graph, append-only hash-chained transparency log |
| `pqcverify` | **Independent offline verifier** (imports only `contracts` + `evidence`, zero network, zero platform deps) |
| `pqcconform` | ML-KEM-768/1024, TLS 1.3 hybrid `X25519MLKEM768` / `SecP384r1MLKEM1024`, downgrade, and DSSE negative test lab + HTML report |
| `pqcbench` | `PQC-MigBench` precision/recall/F1, downgrade-detection, and tamper-rejection benchmark runner |
| `sample-adapter` | Reference external stdin/stdout JSON plugin (`openpqc.adapter/v1`) |

## Quick Start (Windows PowerShell)

```powershell
# 1. Build all 10 standalone binaries
.\scripts\build-all.ps1

# 2. Run unit & red-team security tests
go test -v ./...

# 3. Run the full end-to-end demo (keygen → scan → policy → gate → evidence → verify → conform → bench)
.\scripts\demo-e2e.ps1

# 4. Build an offline air-gap bundle with SHA256SUMS
.\scripts\make-airgap-bundle.ps1
```

## Exit Codes (SPEC-003)

| Code | Meaning |
|---|---|
| `0` | Pass |
| `1` | Internal / tool error |
| `2` | Policy violation |
| `3` | Evidence signing / verification failure |
| `4` | Invalid configuration / input |
| `5` | Required target unavailable in fail-closed mode |

## Security Controls (SPEC-006)
- Never reads private key files (`.key`, `.p12`, `.pfx`, `id_rsa`, `id_ed25519`, or files starting with `PRIVATE KEY-----`).
- Zero telemetry / zero outbound network calls in `scan`, `policy`, `evidence`, and `verify`.
- Fail-closed policy, waiver expiry, evidence, and Kubernetes admission behavior.
- See [spec/docs/THREAT_MODEL.md](spec/docs/THREAT_MODEL.md), [spec/docs/ADRs.md](spec/docs/ADRs.md), and [spec/docs/SPECS.md](spec/docs/SPECS.md).
