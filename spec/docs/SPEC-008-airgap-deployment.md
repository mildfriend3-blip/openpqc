# SPEC-008: Air-Gap Deployment & Reference Architecture

## Air-Gap Bundle Contents
- Cross-compiled standalone binaries (`openpqc`, `pqcscan`, `pqcprobe`, `pqcpolicy`, `pqcgate`, `pqcevidence`, `pqcverify`, `pqcconform`, `pqcbench`, `sample-adapter`)
- `spec/` schemas and engineering specifications
- `policies/` built-in OPA/Rego policy packs
- `integrations/` CI/CD, Envoy/Istio, cert-manager, and Kubernetes Helm manifests
- `SHA256SUMS` covering every file in the bundle
- Optional pinned trust-root public key JSON (`*.trustroot.json`)

## Verification Procedure
```powershell
openpqc verify-bundle --bundle openpqc-airgap-bundle-v1.0.0.zip
```
Operators MUST verify bundle checksums out-of-band before deploying in classified or air-gapped environments. No outbound network calls are performed by `scan`, `policy`, `evidence`, `verify`, `conform`, `bench`, or `verify-bundle`.
