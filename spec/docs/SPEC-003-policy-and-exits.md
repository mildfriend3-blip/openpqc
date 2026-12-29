# SPEC-003: Policy Input/Output Schema & Exit Codes

## Profiles
- `nist-ir-8547`: NIST IR 8547 transition milestones (immediate block on broken crypto; 2030 deprecation / 2035 disallowance warnings for Shor-vulnerable asymmetric crypto).
- `cnsa-2.0`: NSA CNSA 2.0 strict profile (blocks broken crypto, Shor-vulnerable public-key algorithms, AES-128, and classical-only endpoints).
- `eu-uk-pqc`: EU Coordinated PQC Roadmap / UK NCSC 2028–2035 staged transition.
- Custom JSON policy profiles via `--custom-policy`.

## Risk Scoring Formula
`riskScore = round1(100 * S / (S + 100))` where `S = Σ(basePoints × criticalityMult × exposureMult × sensitivityMult × retentionMult)` (diminishing-returns curve in `[0, 100)` so progress on large monorepos produces measurable deltas)
- Criticality: `low=0.7`, `medium=1.0`, `high=1.2`, `critical=1.4`
- Exposure: `internal=1.0`, `partner=1.1`, `internet=1.3`
- Data sensitivity: `public=0.8`, `internal=1.0`, `confidential=1.15`, `regulated=1.3`, `classified=1.5`
- Retention >= 10 years: `1.2`

## Waiver Rules
A waiver MUST specify `id`, `owner`, `justification`, and `expiresAt` (RFC 3339 or `YYYY-MM-DD`). Expired or incomplete waivers are rejected and recorded in `rejectedWaivers`. Active waivers remain visible in `appliedWaivers` and the DSSE evidence graph.

## Exit Codes
| Code | Meaning |
|---|---|
| `0` | Pass (or pass with documented active waivers) |
| `1` | Internal / tool error |
| `2` | Policy violation |
| `3` | Evidence signing / verification failure |
| `4` | Invalid configuration / input |
| `5` | Required target unavailable in fail-closed mode |
