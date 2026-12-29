# Changelog

All notable changes to **OpenPQC** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and OpenPQC follows [Semantic Versioning](https://semver.org/) per `SPEC-001`.

## [1.1.0] - 2026-12-29

### Added
- **Go AST Precision Scanner (`internal/scan/go_ast.go`):** Zero-dependency `go/parser` + `go/ast` analysis for `.go` files eliminates false positives inside regex definitions (`regexp.MustCompile`), documentation strings, and comments while accurately capturing multi-line `rsa.GenerateKey(..., 1024)` calls, aliased imports, and `tls.Config` constants.
- **Inline Comment Stripping & Suppression Annotations (`internal/scan/scan.go`):** Quote-aware trailing/inline comment stripping (`//`, `/* ... */`, and `#` for Python/config) plus `// openpqc:ignore` suppression support across source and Go AST scans.
- **Real-World Adversarial Benchmark (`examples/realworld-bench/`):** Multi-language benchmark corpus with regex decoys, inline comment decoys, Terraform AWS TLS policy, OpenSSH `sshd_config`, Nginx hybrid PQC, Rust `Cargo.toml`, Java `pom.xml`, Python docstrings, and multi-line Go calls.
- **External Signer Plugin Protocol (`openpqc.signer/v1`):** `SubprocessSigner` in `internal/evidence/signer_plugin.go` and `--signer` flag on `openpqc evidence` and `pqcevidence` for KMS, PKCS#11 HSM, and OIDC keyless signing without SDK bloat.
- **OPA/Rego Namespacing & Tests (`policies/openpqc_test.rego`):** Split Rego policies cleanly into `openpqc.nist`, `openpqc.cnsa`, and `openpqc.euuk` packages with Rego v1 unit tests and profile-aware `OptionalOPAEval` queries.
- **Hardened CI Gates (`.github/workflows/openpqc.yml`):** Live `opa check` / `opa test`, `openpqc policy --rego` cross-check, `helm lint` + `helm template`, real-world + 100-repo `PQC-MigBench` thresholds, and live TLS `openpqc webhook --trust-root` AdmissionReview E2E verification.

## [1.0.0] - 2026-12-29

### Added
- **Unified CLI & 9 Standalone Binaries (`go 1.27`, zero external Go dependencies):**
  - `openpqc`, `pqcscan`, `pqcprobe`, `pqcpolicy`, `pqcgate`, `pqcevidence`, `pqcverify`, `pqcconform`, `pqcbench`, and `sample-adapter`.
- **Squad 1 — Cryptographic Discovery & CycloneDX 1.6 CBOM (`internal/scan`):**
  - Parallel worker-pool scanner (`--workers`) with deterministic sorted `bom-ref` assignment for clean `cbom-diff` comparison.
  - Multi-language rules (Go, Java/Kotlin, Python, JS/TS, C/C++, Rust, Nginx/OpenSSL/SSH/K8s/Cloud IaC configs, package manifests, public X.509 certificates, optional binary symbols).
  - `.openpqcignore` support (`--no-ignore`), `--exclude` globs, `--rules` custom JSON regex rules, CODEOWNERS attribution, private-key/symlink exclusion, and `openpqc.adapter/v1` subprocess plugins.
- **Squad 2 — Runtime & Network PQC Probing (`internal/probe`):**
  - Concurrent bounded worker probing (`--concurrency`, `--targets-file`, `--allowlist`) across TLS 1.3 hybrid groups (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`), classical-fallback downgrade detection, SSH-2.0 `KEXINIT`, UDP IKEv2 `SA_INIT`, and baseline drift comparison.
- **Squad 3 — PQC Conformance & Interop Lab (`internal/conform`):**
  - 21 automated FIPS 203 ML-KEM-768/1024, deterministic seed KATs, 50-trial ciphertext bit-flip, TLS 1.3 hybrid/downgrade, SSH hybrid/downgrade, expired-waiver, and DSSE negative tests + HTML matrix export.
- **Squad 4 — Policy Engine, Risk Scoring, SARIF & Fleet Portfolio (`internal/policy`):**
  - Built-in profiles (`nist-ir-8547`, `cnsa-2.0`, `eu-uk-pqc`) + OPA/Rego `v1` policies (`policies/*.rego`) + custom JSON profiles, context-aware smooth diminishing-returns risk scoring (`--criticality`, `--exposure`, `--data-sensitivity`, `--retention-years`), waiver expiry enforcement, SARIF 2.1.0 export, `policy-diff` PR comments, and multi-service `openpqc portfolio` aggregation.
- **Squad 5 — Fail-Closed Gates & Platform Integrations (`internal/gate`, `integrations/`):**
  - Exit codes `0–5`, approval-gated `--pr-plan`, hardened Kubernetes `ValidatingAdmissionWebhook` (`AdmissionReview` v1) supporting optional cryptographic DSSE signature verification (`--trust-root`), Helm chart, GitHub Action, GitLab CI, Jenkins, Envoy/Istio, and cert-manager examples.
- **Squad 6 — Signed Evidence, Transparency Log & Air-Gap Verifier (`internal/evidence`, `internal/bundle`):**
  - Offline Ed25519 keygen, pluggable `Signer` abstraction (`SignWithSigner`), DSSE v1 + in-toto v1 `migration-evidence/v1` predicates with evidence graph, append-only hash-chained `tlog.jsonl` + binary Merkle root (`tlog-root`), multi-trust-root key rotation (`VerifyWithAnyTrustRoot`), standalone zero-platform `pqcverify`, Mermaid/HTML audit reports, and zip-slip/zip-bomb hardened `verify-bundle`.
- **Squad 7 — Security, Red-Team, Formal Property & Fuzz Tests (`security/`):**
  - Tamper rejection, private-key non-leak, webhook fail-closed, zip-slip, formal policy monotonicity properties, and `FuzzVerifyEnvelopeNeverPanics`.
- **Squad 8 — Reproducible Benchmark (`internal/bench`, `PQC-MigBench`):**
  - 100-repo synthetic multi-language corpus generator with comment decoys (`gen-corpus`), precision/recall/F1/FPR evaluator (`bench`), HTML & reproducible `PAPER_DRAFT.md` exporter (`bench-report`).
- **Squad 9 — Air-Gap Command Center & Cross-Platform Tooling (`internal/dashboard`, `scripts/`, `docs/`):**
  - Zero-CDN `dashboard.html` & live server covering CBOM, Runtime Probe, Policy, Roadmap, Evidence & Graph, Conformance Lab, PQC-MigBench, and Fleet Portfolio; Linux/macOS `.sh` scripts, Windows `.ps1` scripts, `Makefile`, `SPEC-001`–`SPEC-008`, `THREAT_MODEL.md`, `ADRs.md`, `GOVERNANCE.md`, `PILOT_GUIDE.md`.
