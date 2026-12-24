# SPEC-001: Versioning and Backward-Compatibility Policy

## Scope
Applies to all OpenPQC binaries, libraries, JSON Schemas, evidence predicates, and adapter protocols.

## Rules
1. **Component SemVer**: Each component (`pqcscan`, `pqcprobe`, `pqcconform`, `pqcpolicy`, `pqcgate`, `pqcevidence`, `pqcverify`, `pqcbench`, `openpqc`) follows Semantic Versioning (`MAJOR.MINOR.PATCH`).
2. **Independent Predicate Versioning**: The in-toto predicate URI (`https://openpqc.dev/attestation/migration-evidence/v1`) versions independently from binary releases. Breaking predicate changes require a new URI suffix (`/v2`).
3. **Schema Compatibility**:
   - Adding optional fields is MINOR-compatible.
   - Removing fields, renaming fields, or changing required semantics is a breaking change requiring an RFC/ADR and MAJOR bump.
4. **Contract Tests**: Every CI run validates CBOM, Policy, Probe, Evidence, Conformance, and Adapter JSON artifacts against contract invariants.
5. **Deprecation Window**: Deprecated flags or schema fields remain supported for at least two minor releases with stderr warnings before removal.
