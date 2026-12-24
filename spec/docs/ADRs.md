# OpenPQC Architecture Decision Records (ADRs)

## ADR-001: CBOM Schema — CycloneDX 1.6 + OpenPQC Properties
Decision: Emit standards-compliant CycloneDX 1.6 JSON (`bomFormat: "CycloneDX"`, `specVersion: "1.6"`) with OpenPQC-namespaced `properties` (`openpqc:*`) for confidence, owner, remediation hint, and quantum risk classification.

## ADR-002: External Adapter Protocol — Versioned Stdin/Stdout JSON
Decision: Use `openpqc.adapter/v1` over stdin/stdout JSON with `--capabilities` and `scan` commands rather than Go `plugin` ABI, avoiding OS/compiler coupling and isolating third-party scanners into bounded subprocesses.

## ADR-003: Policy Engine — Embedded Declarative Evaluator + Optional OPA/Rego
Decision: Ship built-in NIST IR 8547, CNSA 2.0, EU/UK, and custom policy packs plus matching Rego policy files (`policies/*.rego`). Run natively offline with zero dependencies and invoke `opa` optionally when installed.

## ADR-004: Evidence Predicate & Trust Model — DSSE v1 + in-toto v1 + Ed25519
Decision: Wrap `https://openpqc.dev/attestation/migration-evidence/v1` in-toto statements in DSSE v1 envelopes (`application/vnd.in-toto+json`) with exact Pre-Authentication Encoding (PAE) and Ed25519 offline signing. Include an append-only SHA-256 hash-chained local transparency log (`tlog.jsonl`).

## ADR-005: Kubernetes Admission Architecture — Standalone ValidatingAdmissionWebhook
Decision: Provide a minimal standalone HTTPS `AdmissionReview` v1 server (`openpqc webhook`) with fail-closed policy enforcement plus manifests for easy cluster or OPA Gatekeeper integration.

## ADR-006: Policy Bundle Distribution — Air-Gapped Tar/Zip + SHA-256 Manifest
Decision: Distribute offline bundles containing binaries, policy packs, JSON Schemas, trust root public keys, and a signed/checksummed `manifest.json` (`SHA256SUMS`) for air-gapped environments.

## ADR-007: Air-Gap Trust-Root Update Process
Decision: Trust roots are pinned explicitly via `--trust-root` public key JSON/PEM files with SHA-256 `keyid`. Rotation requires out-of-band signature verification and explicit operator replacement.
