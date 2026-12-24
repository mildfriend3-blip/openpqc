# SPEC-002: CycloneDX 1.6 CBOM Profile

## Overview
`pqcscan` emits standards-compliant CycloneDX 1.6 JSON (`bomFormat: "CycloneDX"`, `specVersion: "1.6"`) with OpenPQC-namespaced component properties.

## Required Top-Level Fields
- `bomFormat`: `"CycloneDX"`
- `specVersion`: `"1.6"`
- `serialNumber`: unique URN (`urn:uuid:...`)
- `version`: integer >= 1
- `metadata.timestamp`: RFC 3339 UTC timestamp
- `metadata.tools.components`: tool identity (`pqcscan`, version)
- `components`: array of `cryptographic-asset` entries
- `dependencies`: graph mapping `file:<relative-path>` → `[bom-ref, ...]`

## OpenPQC Extension Properties (`openpqc:*`)
- `openpqc:source`: `go | java | python | js | c | rust | config | x509 | binary | adapter:<name>`
- `openpqc:ruleId`: stable rule identifier (e.g., `CR-MD5`, `CR-RSA-1024`, `CR-MLKEM`)
- `openpqc:family`: normalized algorithm family (`RSA`, `ECDSA`, `ML-KEM`, `ML-DSA`, `TLS`, `SSH`, etc.)
- `openpqc:quantumRisk`: `critical | high | medium | hybrid | safe | unknown`
- `openpqc:confidence`: decimal confidence score `0.00–1.00`
- `openpqc:owner`: owner resolved from `CODEOWNERS` or `unassigned`
- `openpqc:remediation`: actionable migration guidance

## Privacy / Secret Invariant
Private key material MUST NEVER be loaded into memory for parsing, serialized into a CBOM, logged, or emitted in error messages.
