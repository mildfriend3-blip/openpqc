# SPEC-005: External Scanner Adapter Protocol (`openpqc.adapter/v1`)

## Motivation
Avoids Go `plugin` ABI coupling, isolates vendor/third-party scanners as bounded subprocesses, and enables uniform KMS/HSM/SAST ingestion without modifying core `pqcscan`.

## Invocation Contract
1. Capability discovery:
   ```text
   <adapter> --capabilities
   ```
   Must output JSON containing `protocolVersion: "openpqc.adapter/v1"`, `name`, `version`, and `capabilities[]`.
2. Scan execution:
   ```text
   echo '{"rootDir":"/path/to/repo"}' | <adapter> scan
   ```
   Must output JSON containing `protocolVersion`, `adapter`, and `findings[]`.

## Safety Controls
- Bounded subprocess execution timeout (`10s` default).
- Strictly rejects unknown `protocolVersion` or malformed JSON.
- Adapter output is normalized into CycloneDX 1.6 components tagged with `openpqc:source=adapter:<name>`.
