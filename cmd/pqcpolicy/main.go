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
	profile := flag.String("profile", "nist-ir-8547", "policy profile: nist-ir-8547, cnsa-2.0, eu-uk-pqc")
	customPolicy := flag.String("custom-policy", "", "optional custom policy JSON path")
	waiversPath := flag.String("waivers", "", "optional waivers JSON")
	criticality := flag.String("criticality", "medium", "asset criticality: low, medium, high, critical")
	exposure := flag.String("exposure", "internal", "asset exposure: internal, partner, internet")
	sensitivity := fsDefaultSensitivity()
	retention := flag.Int("retention-years", 5, "data retention horizon in years")
	out := flag.String("out", "policy.json", "output policy JSON")
	sarifOut := flag.String("sarif", "", "optional SARIF output path")
	regoPath := flag.String("rego", "", "optional Rego file to cross-check via opa eval")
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
	in := contracts.PolicyInput{
		SchemaVersion: contracts.SchemaVersion,
		Profile:       *profile,
		AssetContext: contracts.AssetContext{
			Criticality:     *criticality,
			Exposure:        *exposure,
			DataSensitivity: *sensitivity,
			RetentionYears:  *retention,
		},
		CBOM: cbom,
	}
	if *probePath != "" {
		var pr contracts.ProbeReport
		if err := contracts.ReadJSONFile(*probePath, &pr); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(contracts.ExitInvalidInput)
		}
		in.ProbeReport = &pr
	}
	if *waiversPath != "" {
		var ws []contracts.Waiver
		if err := contracts.ReadJSONFile(*waiversPath, &ws); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(contracts.ExitInvalidInput)
		}
		in.Waivers = ws
	}
	res, err := policy.Evaluate(in, *customPolicy, time.Now().UTC())
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(contracts.ExitInvalidInput)
	}
	if err := contracts.WriteJSONFile(*out, res); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(contracts.ExitToolError)
	}
	if *sarifOut != "" {
		if err := contracts.WriteJSONFile(*sarifOut, policy.ExportSARIF(res)); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(contracts.ExitToolError)
		}
	}
	if *regoPath != "" {
		if opaOut, used, opaErr := policy.OptionalOPAEval(*regoPath, in); opaErr != nil {
			fmt.Fprintln(os.Stderr, "opa warning:", opaErr)
		} else if used {
			fmt.Println("opa cross-check:", opaOut)
		}
	}
	fmt.Printf("pqcpolicy: decision=%s risk=%.1f errors=%d -> %s\n", res.Decision, res.RiskScore, res.Summary.BlockingErrors, *out)
}

func fsDefaultSensitivity() *string {
	return flag.String("data-sensitivity", "internal", "data sensitivity: public, internal, confidential, regulated, classified")
}
