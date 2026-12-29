## Summary
<!-- Briefly describe what this PR changes and which OpenPQC squad/spec area it affects. -->

## Related Spec / Issue
- Spec/ADR (if applicable): <!-- e.g., SPEC-002, ADR-004 -->

## Verification Checklist
- [ ] `go vet ./...` passes
- [ ] `go test -race ./...` passes
- [ ] Preserves private-key skip, zero-telemetry, and fail-closed invariants (`SPEC-006`)
- [ ] Standalone `cmd/pqcverify` remains isolated to `contracts` + `evidence` (`SPEC-004`)
- [ ] End-to-end demo / conformance lab verified (`make demo` or `./scripts/demo-e2e.ps1`)
