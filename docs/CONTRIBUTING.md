# Contributing to OpenPQC

## Prerequisites
- Go 1.27+ (zero external runtime dependencies)

## Local Workflow

### Linux / macOS
```bash
make vet test-race build
./scripts/demo-e2e.sh
```

### Windows (PowerShell)
```powershell
go vet ./...
go test -v ./...
.\scripts\build-all.ps1
.\scripts\demo-e2e.ps1
```

## Pull Request Checklist
- [ ] `go vet ./...` and all unit, formal property, fuzz, and red-team security tests pass.
- [ ] Standalone `cmd/pqcverify` imports only `contracts` and `evidence` (`SPEC-004`).
- [ ] Any schema/contract change updates `spec/schemas/` and `spec/docs/ADRs.md`.
- [ ] No private key bytes are read, logged, or serialized anywhere (`SPEC-006`).
- [ ] Fail-closed exit code semantics (`0–5`) are preserved.
