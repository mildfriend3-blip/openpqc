# Contributing to OpenPQC

## Prerequisites
- Go 1.27+ (zero external runtime dependencies)

## Local Workflow
```powershell
go test -v ./...
.\scripts\build-all.ps1
.\scripts\demo-e2e.ps1
```

## Pull Request Checklist
- [ ] All unit, contract, and red-team security tests pass (`go test -v ./...`).
- [ ] Any schema/contract change updates `spec/schemas/` and `spec/docs/ADRs.md`.
- [ ] No private key bytes are read, logged, or serialized anywhere.
- [ ] Fail-closed exit code semantics (`0–5`) are preserved.
