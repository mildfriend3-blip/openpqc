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
	maxRisk := flag.Float64("max-risk", 0, "max risk score")
	failOnWarn := flag.Bool("fail-on-warning", false, "fail on warnings")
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
	gr := gate.EvaluateGate(po, *maxRisk, *failOnWarn, true)
	fmt.Printf("pqcgate: status=%s exit=%d — %s\n", gr.Status, gr.ExitCode, gr.Reason)
	os.Exit(gr.ExitCode)
}
