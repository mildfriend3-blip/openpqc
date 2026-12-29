package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/openpqc/openpqc/internal/contracts"
	"github.com/openpqc/openpqc/internal/evidence"
)

func main() {
	artifact := flag.String("artifact", "", "artifact name")
	cbomPath := flag.String("cbom", "", "CBOM JSON")
	policyPath := flag.String("policy", "", "policy output JSON")
	probePath := flag.String("probe", "", "optional probe JSON")
	keyPath := flag.String("key", "", "Ed25519 private key JSON")
	signerBin := flag.String("signer", "", "optional external signer binary implementing openpqc.signer/v1")
	approvals := flag.String("approvals", "", "comma-separated approver identities")
	tlog := flag.String("tlog", "", "optional tlog JSONL path")
	out := flag.String("out", "evidence.dsse.json", "DSSE envelope output")
	flag.Parse()

	if *cbomPath == "" || *policyPath == "" || (*keyPath == "" && *signerBin == "") {
		fmt.Fprintln(os.Stderr, "--cbom, --policy, and either --key or --signer required")
		os.Exit(contracts.ExitInvalidInput)
	}
	var apps []string
	for _, a := range strings.Split(*approvals, ",") {
		if a = strings.TrimSpace(a); a != "" {
			apps = append(apps, a)
		}
	}
	req := evidence.SignRequest{
		ArtifactName: *artifact, CBOMPath: *cbomPath, PolicyPath: *policyPath,
		ProbePath: *probePath, PrivateKeyPath: *keyPath, Approvals: apps, TLogPath: *tlog,
	}
	var (
		env contracts.DSSEEnvelope
		err error
	)
	if *signerBin != "" {
		signer, sErr := evidence.NewSubprocessSigner(*signerBin, 15*time.Second)
		if sErr != nil {
			fmt.Fprintln(os.Stderr, sErr)
			os.Exit(contracts.ExitEvidenceFailure)
		}
		env, _, err = evidence.SignWithSigner(req, signer)
	} else {
		env, _, err = evidence.Sign(req)
	}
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
