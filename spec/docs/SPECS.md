# OpenPQC Specifications Index

| Spec | Title | Location |
|---|---|---|
| SPEC-001 | Versioning & Compatibility Policy (SemVer per component, independent predicate versioning) | `spec/schemas/*.schema.json` |
| SPEC-002 | CBOM Profile on CycloneDX 1.6 | `spec/schemas/cbom.schema.json` |
| SPEC-003 | Policy Input/Output Schema & Exit Codes (`0–5`) | `spec/schemas/policy-*.schema.json` |
| SPEC-004 | Evidence Predicate & DSSE Envelope (`migration-evidence/v1`) | `spec/schemas/evidence-envelope.schema.json` |
| SPEC-005 | Scanner Adapter Protocol (`openpqc.adapter/v1`) | `spec/schemas/plugin-protocol.schema.json` |
| SPEC-006 | Threat Model & Required Controls | `spec/docs/THREAT_MODEL.md` |
| SPEC-007 | Probe & Conformance Report Schemas | `spec/schemas/probe-report.schema.json`, `conformance-report.schema.json` |
| SPEC-008 | Air-Gap Deployment & Reference Architecture | `scripts/make-airgap-bundle.ps1`, `integrations/k8s/webhook.yaml` |

## Failure Semantics (Exit Codes)
| Code | Meaning |
|---|---|
| `0` | Pass |
| `1` | Internal / tool error |
| `2` | Policy violation |
| `3` | Evidence signing / verification failure |
| `4` | Invalid configuration / input |
| `5` | Required target unavailable in fail-closed mode |
