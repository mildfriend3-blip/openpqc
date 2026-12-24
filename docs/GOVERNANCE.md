# OpenPQC Governance & Continuity Model

## Squad Structure (Reference Model)
| Squad | Area | Repository / Path |
|---|---|---|
| Architecture Council | Specs, schemas, ADRs, threat model | `spec/` |
| Squad 1 | Discovery & CycloneDX CBOM | `internal/scan/`, `cmd/pqcscan/` |
| Squad 2 | Runtime & Network Probing | `internal/probe/`, `cmd/pqcprobe/` |
| Squad 3 | Conformance & Interop Lab | `internal/conform/`, `cmd/pqcconform/` |
| Squad 4 | Policy & Migration Planner | `internal/policy/`, `policies/`, `cmd/pqcpolicy/` |
| Squad 5 | Enforcement & Integrations | `internal/gate/`, `integrations/`, `cmd/pqcgate/` |
| Squad 6 | Evidence, Transparency & Audit | `internal/evidence/`, `cmd/pqcevidence/`, `cmd/pqcverify/` |
| Squad 7 | Security, Red Team & Formal Methods | `security/` |
| Squad 8 | Benchmark & Research (`PQC-MigBench`) | `internal/bench/`, `cmd/pqcbench/` |
| Squad 9 | Product, Docs, Releases & Pilots | `cmd/openpqc/`, `docs/`, `scripts/` |

## Change Control
- Any breaking schema or predicate change requires an ADR in `spec/docs/ADRs.md` and a major version bump.
- Security lead holds veto power on private-key handling, fail-open regressions, and trust-root policy changes.
- Cadence: 2-week sprints, monthly integration releases, quarterly public releases.

## Open-Source Foundation Readiness
- Apache-2.0 / MIT-compatible zero-dependency Go architecture.
- Ready for OpenSSF Scorecard, SLSA provenance, CycloneDX SBOM, and PQCA/OpenSSF sandbox submission.
