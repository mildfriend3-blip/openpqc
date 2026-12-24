package main

import (
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/openpqc/openpqc/internal/contracts"
	"github.com/openpqc/openpqc/internal/policy"
)

func main() {
	cbomPath := flag.String("cbom", "", "input CBOM JSON")
	probePath := flag.String("probe", "", "optional probe report JSON")
	profile := flag.String("profile", "nist-ir-8547", "policy profile")
	waiversPath := flag.String("waivers", "", "optional waivers JSON")
	out := flag.String("out", "policy.json", "output policy JSON")
	sarifOut := flag.String("sarif", "", "optional SARIF output path")
	flag.Parse()

	if *cbomPath == "" {
		fmt.Fprintln(os.Stderr, "--cbom required")
		os.Exit(contracts.ExitInvalidInput)
	}
	var cbom contracts.CBOM
	if err := contracts.ReadJSONFile(*cbomPath, &cbom); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(contracts.ExitInvalidInput)
	}
	in := contracts.PolicyInput{SchemaVersion: contracts.SchemaVersion, Profile: *profile, CBOM: cbom}
	if *probePath != "" {
		var pr contracts.ProbeReport
		if err := contracts.ReadJSONFile(*probePath, &pr); err == nil {
			in.ProbeReport = &pr
		}
	}
	if *waiversPath != "" {
		var ws []contracts.Waiver
		if err := contracts.ReadJSONFile(*waiversPath, &ws); err == nil {
			in.Waivers = ws
		}
	}
	res, err := policy.Evaluate(in, "", time.Now().UTC())
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(contracts.ExitInvalidInput)
	}
	if err := contracts.WriteJSONFile(*out, res); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(contracts.ExitToolError)
	}
	if *sarifOut != "" {
		_ = contracts.WriteJSONFile(*sarifOut, policy.ExportSARIF(res))
	}
	fmt.Printf("pqcpolicy: decision=%s risk=%.1f errors=%d -> %s\n", res.Decision, res.RiskScore, res.Summary.BlockingErrors, *out)
}
