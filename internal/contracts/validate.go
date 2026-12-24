package contracts

import (
	"fmt"
	"strings"
)

// ValidateCBOM enforces SPEC-002 contract invariants on a CycloneDX 1.6 CBOM.
func ValidateCBOM(c CBOM) []string {
	var errs []string
	if c.BOMFormat != CycloneDXFormat {
		errs = append(errs, fmt.Sprintf("bomFormat must be %q, got %q", CycloneDXFormat, c.BOMFormat))
	}
	if c.SpecVersion != CycloneDXSpecVer {
		errs = append(errs, fmt.Sprintf("specVersion must be %q, got %q", CycloneDXSpecVer, c.SpecVersion))
	}
	if c.Version < 1 {
		errs = append(errs, "version must be >= 1")
	}
	if strings.TrimSpace(c.Metadata.Timestamp) == "" {
		errs = append(errs, "metadata.timestamp is required")
	}
	seen := map[string]bool{}
	for i, comp := range c.Components {
		if strings.TrimSpace(comp.BOMRef) == "" {
			errs = append(errs, fmt.Sprintf("components[%d].bom-ref is required", i))
		} else if seen[comp.BOMRef] {
			errs = append(errs, fmt.Sprintf("duplicate bom-ref %q", comp.BOMRef))
		} else {
			seen[comp.BOMRef] = true
		}
		if strings.TrimSpace(comp.Name) == "" {
			errs = append(errs, fmt.Sprintf("components[%d].name is required", i))
		}
	}
	return errs
}

// ValidatePolicyOutput enforces SPEC-003 contract invariants.
func ValidatePolicyOutput(p PolicyOutput) []string {
	var errs []string
	if p.PolicyVersion == "" {
		errs = append(errs, "policyVersion is required")
	}
	if p.Profile == "" {
		errs = append(errs, "profile is required")
	}
	switch p.Decision {
	case "pass", "fail", "waived":
	default:
		errs = append(errs, fmt.Sprintf("invalid decision %q", p.Decision))
	}
	if p.RiskScore < 0 || p.RiskScore > 100 {
		errs = append(errs, fmt.Sprintf("riskScore %.1f out of [0,100]", p.RiskScore))
	}
	if strings.TrimSpace(p.Timestamp) == "" {
		errs = append(errs, "timestamp is required")
	}
	return errs
}

// ValidateAdapterResponse enforces SPEC-005 contract invariants.
func ValidateAdapterResponse(r AdapterResponse) []string {
	var errs []string
	if r.ProtocolVersion != AdapterProtocolV1 {
		errs = append(errs, fmt.Sprintf("protocolVersion must be %q, got %q", AdapterProtocolV1, r.ProtocolVersion))
	}
	if strings.TrimSpace(r.Adapter.Name) == "" {
		errs = append(errs, "adapter.name is required")
	}
	for i, f := range r.Findings {
		if strings.TrimSpace(f.Algorithm) == "" {
			errs = append(errs, fmt.Sprintf("findings[%d].algorithm is required", i))
		}
		if f.Confidence < 0 || f.Confidence > 1 {
			errs = append(errs, fmt.Sprintf("findings[%d].confidence %.2f out of [0,1]", i, f.Confidence))
		}
	}
	return errs
}
