// Reference external adapter implementing openpqc.adapter/v1 (SPEC-005).
// Demonstrates vendor-neutral cloud KMS/HSM metadata ingestion over stdin/stdout JSON.
package main

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/openpqc/openpqc/internal/contracts"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: sample-adapter --capabilities | scan")
		os.Exit(contracts.ExitInvalidInput)
	}
	switch os.Args[1] {
	case "--capabilities":
		caps := contracts.AdapterCapabilities{
			ProtocolVersion: contracts.AdapterProtocolV1,
			Name:            "sample-kms-metadata",
			Version:         "1.0.0",
			Capabilities:    []string{"kms-metadata", "hsm-inventory"},
		}
		_ = json.NewEncoder(os.Stdout).Encode(caps)
	case "scan":
		var req struct {
			RootDir string `json:"rootDir"`
		}
		_ = json.NewDecoder(os.Stdin).Decode(&req)
		resp := contracts.AdapterResponse{
			ProtocolVersion: contracts.AdapterProtocolV1,
			Adapter: contracts.AdapterInfo{
				Name:    "sample-kms-metadata",
				Version: "1.0.0",
			},
			Findings: []contracts.AdapterFinding{{
				ID:          "KMS-001",
				Algorithm:   "AWS-KMS-RSA_2048",
				Family:      "RSA",
				KeySize:     2048,
				Primitive:   "pke",
				Location:    "cloud://kms/alias/payments-key",
				Confidence:  1.0,
				QuantumRisk: contracts.RiskHigh,
				Remediation: "Track cloud KMS migration to ML-KEM/ML-DSA-backed keys.",
				Source:      "sample-kms-metadata",
			}},
		}
		_ = json.NewEncoder(os.Stdout).Encode(resp)
	default:
		fmt.Fprintf(os.Stderr, "unknown adapter command: %s\n", os.Args[1])
		os.Exit(contracts.ExitInvalidInput)
	}
}
