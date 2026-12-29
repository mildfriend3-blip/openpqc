# OpenPQC Pilot Deployment Guide

## Recommended Pilot Cohort
1. **University / Research Lab**: Run `pqcscan` + `pqcconform` + `pqcbench` across internal research services.
2. **Government / State CERT**: Deploy the air-gapped bundle (`openpqc-airgap-bundle-v1.1.0.zip`) with offline Ed25519 trust roots and `pqcverify`.
3. **Enterprise CI/CD**: Adopt `pqcscan` + `pqcpolicy` + `pqcgate` incrementally via GitHub Action, GitLab CI, or Jenkins — no full platform lock-in required.

## 5-Step Pilot Checklist
1. Verify bundle integrity: `openpqc verify-bundle --bundle openpqc-airgap-bundle-v1.1.0.zip`.
2. Generate offline signing keypair & pin trust root: `openpqc keygen --out-dir keys --name pilot`.
3. Scan repository (read-only, zero telemetry): `openpqc scan --target <repo> --out cbom.json`.
4. Evaluate baseline policy & export SARIF: `openpqc policy --cbom cbom.json --profile nist-ir-8547 --out policy.json --sarif openpqc.sarif`.
5. Sign & independently verify evidence: `openpqc evidence ...` → `pqcverify ...`.
