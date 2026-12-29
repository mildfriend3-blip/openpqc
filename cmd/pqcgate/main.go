package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/openpqc/openpqc/internal/contracts"
	"github.com/openpqc/openpqc/internal/gate"
)

func main() {
	policyPath := flag.String("policy", "", "policy output JSON")
	maxRisk := flag.Float64("max-risk", 0, "max risk score (0 = disabled)")
	failOnWarn := flag.Bool("fail-on-warning", false, "fail on warnings")
	failClosedTargets := flag.Bool("fail-closed-targets", true, "return exit 5 if probed target unreachable")
	prOut := flag.String("pr-plan", "", "optional markdown path for approval-gated migration PR proposal")
	flag.Parse()

	if *policyPath == "" {
		fmt.Fprintln(os.Stderr, "--policy required")
		os.Exit(contracts.ExitInvalidInput)
	}
	var po contracts.PolicyOutput
	if err := contracts.ReadJSONFile(*policyPath, &po); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(contracts.ExitInvalidInput)
	}
	if *prOut != "" {
		if err := os.WriteFile(*prOut, []byte(gate.GenerateMigrationPRPlan(po)), 0o644); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(contracts.ExitToolError)
		}
	}
	gr := gate.EvaluateGate(po, *maxRisk, *failOnWarn, *failClosedTargets)
	fmt.Printf("pqcgate: status=%s exit=%d — %s\n", gr.Status, gr.ExitCode, gr.Reason)
	os.Exit(gr.ExitCode)
}
