# SPEC-004: Evidence Predicate & DSSE Envelope

## Envelope
OpenPQC uses **DSSE v1** with `payloadType: "application/vnd.in-toto+json"` and exact Pre-Authentication Encoding:

```text
PAE(type, body) = "DSSEv1 " + len(type) + " " + type + " " + len(body) + " " + body
```

Signing algorithm: **Ed25519** (offline key mode, built-in `Signer` interface, and `openpqc.signer/v1` subprocess plugin protocol for KMS / HSM / OIDC keyless providers).

## in-toto Statement v1
- `_type`: `"https://in-toto.io/Statement/v1"`
- `subject`: `[{ name, digest: { sha256: <cbom-sha256> } }]`
- `predicateType`: `"https://openpqc.dev/attestation/migration-evidence/v1"`
- `predicate` binds: `cbomHash`, `policyVersion`, `policyProfile`, `policyHash`, `probeHash`, `decision`, `riskScore`, `blockingErrors`, `waivers`, `approvals`, `timestamp`, `evidenceGraph`.

## Transparency Log (`tlog.jsonl`)
Append-only JSONL ledger where each entry commits to `index | timestamp | envelopeSha256 | subjectDigest | keyid | prevEntryHash`. Entry 0 uses 64 ASCII zeroes as `prevEntryHash`.

## Offline Verifier (`pqcverify`)
Must import zero scanner/probe/policy packages, make zero network calls, and fail closed on any signature mismatch, wrong trust root, digest mismatch, expired waiver, or broken transparency-log chain.
