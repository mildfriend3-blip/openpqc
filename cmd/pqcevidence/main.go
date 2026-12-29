package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/openpqc/openpqc/internal/contracts"
	"github.com/openpqc/openpqc/internal/evidence"
)

func main() {
	artifact := flag.String("artifact", "", "artifact name")
	cbomPath := flag.String("cbom", "", "CBOM JSON")
	policyPath := flag.String("policy", "", "policy output JSON")
	probePath := flag.String("probe", "", "optional probe JSON")
	keyPath := flag.String("key", "", "Ed25519 private key JSON")
	approvals := flag.String("approvals", "", "comma-separated approver identities")
	tlog := flag.String("tlog", "", "optional tlog JSONL path")
	out := flag.String("out", "evidence.dsse.json", "DSSE envelope output")
	flag.Parse()

	if *cbomPath == "" || *policyPath == "" || *keyPath == "" {
		fmt.Fprintln(os.Stderr, "--cbom, --policy, --key required")
		os.Exit(contracts.ExitInvalidInput)
	}
	var apps []string
	for _, a := range strings.Split(*approvals, ",") {
		if a = strings.TrimSpace(a); a != "" {
			apps = append(apps, a)
		}
	}
	env, _, err := evidence.Sign(evidence.SignRequest{
		ArtifactName: *artifact, CBOMPath: *cbomPath, PolicyPath: *policyPath,
		ProbePath: *probePath, PrivateKeyPath: *keyPath, Approvals: apps, TLogPath: *tlog,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(contracts.ExitEvidenceFailure)
	}
	if err := contracts.WriteJSONFile(*out, env); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(contracts.ExitToolError)
	}
	fmt.Printf("pqcevidence: signed -> %s (keyid=%s)\n", *out, env.Signatures[0].KeyID)
}
