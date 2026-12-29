# OpenPQC — Open Post-Quantum Migration Infrastructure (v1.1.0)

[![OpenPQC CI](https://github.com/mildfriend3-blip/openpqc/actions/workflows/openpqc.yml/badge.svg)](https://github.com/mildfriend3-blip/openpqc/actions/workflows/openpqc.yml)
[![Go 1.27](https://img.shields.io/badge/Go-1.27_stdlib_only-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Standards: NIST IR 8547 | CNSA 2.0 | CycloneDX 1.6 | DSSE](https://img.shields.io/badge/Standards-NIST_IR_8547_|_CNSA_2.0_|_CycloneDX_1.6_|_DSSE-2ea44f)](spec/docs/SPECS.md)

**Make post-quantum cryptography (PQC) migration measurable, automatable, verifiable, scalable, and vendor-neutral** — from multi-language repositories and X.509 certificates to live TLS/SSH/IKEv2 endpoints, CI/CD gates, Kubernetes admission, multi-service fleet governance, and air-gapped audit verification.

Built in **Go 1.27** with **zero external Go module dependencies** and **native FIPS 203 ML-KEM-768/1024 + TLS 1.3 hybrid key exchange (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`)**.

---

## Who OpenPQC Is Built For

| Stakeholder | Core Workflow | Key Guarantees |
|---|---|---|
| **AppSec, Platform & DevSecOps Teams** | Scan codebases, manifests, IaC & endpoints; block regressions in GitHub Actions, GitLab CI, Jenkins, or Kubernetes | Parallel multi-core scanning, `.openpqcignore` incremental onboarding, custom `--rules`, approval-gated `--pr-plan` (never mutates prod keys) |
| **Governments, State CERTs & Air-Gapped Operators** | Run completely offline with SHA-256 verified zip bundles and pinned Ed25519 trust roots (`SPEC-008`) | Zero telemetry, zero external dependencies, deterministic builds, non-root `scratch` container |
| **Compliance Officers, CISOs & Auditors** | Aggregate organization-wide readiness (`portfolio`), track waiver expiries, verify DSSE/in-toto chains independently with `pqcverify` | `pqcverify` imports strictly `contracts` + `evidence`; tamper-evident hash-chained `tlog.jsonl` + binary Merkle root |
| **Universities & Cryptography Researchers** | Validate PQC primitives/handshakes (`pqcconform`) and measure scanner precision/recall (`pqcbench`) | 21 automated ML-KEM/TLS/SSH/policy checks + 100-repo reproducible `PQC-MigBench` corpus + `PAPER_DRAFT.md` |

---

## Architecture

```text
Discovery / Inventory (pqcscan)  ──►  CycloneDX 1.6 CBOM + Crypto Dependency Graph (.openpqcignore, --workers, --rules)
Runtime Probing (pqcprobe)       ──►  Concurrent TLS 1.3 Hybrid PQC, SSH KEX, IKEv2, Downgrade & Drift Report
                                              │
                                              ▼
Policy, Risk & Fleet Planner (pqcpolicy / portfolio)
  NIST IR 8547 · CNSA 2.0 · EU/UK · Custom JSON/Rego v1 · Waivers · SARIF 2.1.0 · Fleet Aggregation
                                              │
                    ┌─────────────────────────┼─────────────────────────┐
                    ▼                         ▼                         ▼
         CI/CD & K8s Gate (pqcgate)   Conformance Lab (pqcconform)   Evidence & Audit (pqcevidence)
         Exit 0–5 · GitHub/GitLab     21 Tests: ML-KEM-768/1024      DSSE v1 · in-toto v1 · Ed25519
         Jenkins · K8s DSSE Webhook   TLS/SSH Hybrid · Negative      Append-Only TLog · pqcverify
                                              │
                                              ▼
                          Benchmark Harness (pqcbench / PQC-MigBench)
                          Precision · Recall · F1 · Downgrade · Tamper Rejection
```

---

## Independently Adoptable Binaries & Commands

Every component compiles into a single static binary so teams can adopt one capability (e.g., `pqcscan` or `pqcverify`) without platform lock-in:

| Binary / Subcommand | Responsibility |
|---|---|
| `openpqc` | Unified CLI (`scan`, `probe`, `policy`, `gate`, `portfolio`, `keygen`, `evidence`, `verify`, `conform`, `bench`, `gen-corpus`, `bench-report`, `audit-report`, `cbom-diff`, `policy-diff`, `tlog-root`, `dashboard`, `verify-bundle`, `webhook`) |
| `pqcscan` | Parallel Go AST (`go/ast`) + source (Java/Kotlin, Python, JS/TS, C/C++, Rust), config (Nginx, OpenSSL, SSH, K8s, Cloud/Terraform), package manifest, X.509 cert, optional binary symbol, and `openpqc.adapter/v1` scanner -> CycloneDX 1.6 CBOM (`--workers`, `--rules`, `.openpqcignore`, inline comment stripping) |
| `pqcprobe` | Concurrent live TLS 1.3 hybrid (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`) + classical downgrade check, raw SSH-2.0 `KEXINIT` parser, UDP IKEv2 probe, `--targets-file`, `--allowlist`, drift diff |
| `pqcpolicy` | NIST IR 8547, CNSA 2.0, EU/UK PQC, and custom policy engine, smooth diminishing-returns risk scoring (`--criticality`, `--exposure`, `--data-sensitivity`, `--retention-years`), waiver expiry audit, SARIF 2.1.0, optional `opa eval` cross-check |
| `pqcgate` | Fail-closed CI gate (exit codes `0–5`), approval-gated migration PR proposal (`--pr-plan`), hardened Kubernetes `ValidatingAdmissionWebhook` (`webhook`, supports optional live `--trust-root` DSSE verification) |
| `pqcevidence` | Ed25519 DSSE v1 + in-toto v1 (`migration-evidence/v1`) signer (`SignWithSigner` + external `openpqc.signer/v1` `--signer` for KMS/HSM/OIDC), evidence graph, append-only hash-chained `tlog.jsonl` + SHA-256 Merkle root |
| `pqcverify` | **Isolated offline verifier** (imports strictly `contracts` + `evidence`; accepts single file, CSV, or directory of rotated trust roots) |
| `pqcconform` | 21-test FIPS 203 ML-KEM-768/1024, deterministic seed KATs, 50-trial bit-flip implicit rejection, TLS 1.3 / SSH hybrid & downgrade, and DSSE/waiver negative tests + HTML matrix |
| `pqcbench` | `PQC-MigBench` evaluator & 100-repo synthetic + real-world adversarial multi-language corpus (`examples/realworld-bench`) + `PAPER_DRAFT.md` |
| `sample-adapter` | Reference external stdin/stdout JSON plugin (`openpqc.adapter/v1`) for cloud KMS / HSM metadata ingestion |

---

## Quick Start

### Linux / macOS
```bash
# 1. Build all 10 binaries and verify vet + race detector + security tests
make vet test-race build

# 2. Run end-to-end demo (keygen -> scan -> policy -> gate -> evidence -> verify -> conform -> bench -> portfolio -> dashboard)
./scripts/demo-e2e.sh

# 3. Build & verify air-gapped zip bundle (with SHA256SUMS)
make bundle
```

### Windows (PowerShell)
```powershell
# 1. Build all 10 standalone binaries
.\scripts\build-all.ps1

# 2. Run unit, formal property & red-team tests
go test -v ./...

# 3. Run the full 11-step end-to-end demo + 100-repo benchmark + self-dogfooding + offline dashboard
.\scripts\demo-e2e.ps1

# 4. Build & verify offline air-gap bundle
.\scripts\make-airgap-bundle.ps1
.\bin\openpqc.exe verify-bundle --bundle .\openpqc-airgap-bundle-v1.1.0.zip
```

---

## Enterprise & Fleet Scale Examples

```bash
# Scale scanning across a large monorepo with custom rules and ignore file
openpqc scan --target ./monorepo --workers 16 --rules ./org-crypto-rules.json --out cbom.json

# Concurrent controlled-testbed TLS/SSH probing from an inventory file
openpqc probe --targets-file ./endpoints.txt --concurrency 32 --allowlist "10.0.0.0/8,internal.corp" --fail-closed --out probe.json

# Aggregate dozens/hundreds of repo policy decisions into a CISO / CERT Fleet Posture report
openpqc portfolio --dir ./org-policies --out portfolio.json --html portfolio.html

# Verify signed evidence with zero-downtime key rotation (trust-root directory)
pqcverify --envelope evidence.dsse.json --trust-root ./trusted-keys/ --cbom cbom.json --policy policy.json --tlog tlog.jsonl

# Open the zero-CDN air-gapped Command Center offline
openpqc dashboard --dir ./demo-output --out dashboard.html
```

---

## CI/CD & Kubernetes Admission Integrations

- **GitHub Actions:** [integrations/github-action/action.yml](integrations/github-action/action.yml) and [.github/workflows/openpqc.yml](.github/workflows/openpqc.yml)
- **GitLab CI & Jenkins:** [integrations/gitlab-ci/openpqc.gitlab-ci.yml](integrations/gitlab-ci/openpqc.gitlab-ci.yml) and [integrations/jenkins/Jenkinsfile](integrations/jenkins/Jenkinsfile)
- **Kubernetes ValidatingAdmissionWebhook & Helm Chart:** [integrations/k8s/webhook.yaml](integrations/k8s/webhook.yaml) and [integrations/k8s/helm/](integrations/k8s/helm/Chart.yaml)
- **Envoy / Istio Hybrid PQC TLS & cert-manager:** [integrations/envoy-istio/envoy-pqc-tls.yaml](integrations/envoy-istio/envoy-pqc-tls.yaml) and [integrations/cert-manager/pqc-certificate.yaml](integrations/cert-manager/pqc-certificate.yaml)
- **Container Image:** Non-root multi-stage `scratch` image in [Dockerfile](Dockerfile) (`USER 65532:65532`)

---

## Exit Codes (`SPEC-003`)

| Code | Meaning |
|---|---|
| `0` | Pass |
| `1` | Internal / tool error |
| `2` | Policy violation |
| `3` | Evidence signing / verification failure |
| `4` | Invalid configuration / input |
| `5` | Required target unavailable in fail-closed mode |

---

## Specifications, Threat Model & Governance

- [SPEC-001 – SPEC-008 Index](spec/docs/SPECS.md) · [Architecture Decision Records](spec/docs/ADRs.md) · [Threat Model (`SPEC-006`)](spec/docs/THREAT_MODEL.md)
- [JSON Schemas](spec/schemas/cbom.schema.json) (`cbom`, `policy-input`, `policy-output`, `evidence-envelope`, `probe-report`, `conformance-report`, `plugin-protocol`)
- [Governance Model](docs/GOVERNANCE.md) · [Pilot Deployment Guide](docs/PILOT_GUIDE.md) · [Contributing Guide](docs/CONTRIBUTING.md) · [Security Policy](SECURITY.md)

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
