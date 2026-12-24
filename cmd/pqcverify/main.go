// Independent offline verifier binary (SPEC-004).
// Imports ONLY contracts and evidence — zero dependency on scanner, probe, policy, or network.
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
	envPath := flag.String("envelope", "", "DSSE envelope JSON path")
	trustRoot := flag.String("trust-root", "", "public trust root JSON path")
	cbomPath := flag.String("cbom", "", "optional CBOM JSON path")
	policyPath := flag.String("policy", "", "optional policy output JSON path")
	probePath := flag.String("probe", "", "optional probe report JSON path")
	tlog := flag.String("tlog", "", "optional transparency log JSONL path")
	flag.Parse()

	if *envPath == "" || *trustRoot == "" {
		fmt.Fprintln(os.Stderr, "usage: pqcverify --envelope <file> --trust-root <file> [--cbom <file>] [--policy <file>] [--probe <file>] [--tlog <file>]")
		os.Exit(contracts.ExitInvalidInput)
	}
	vr := evidence.Verify(evidence.VerifyRequest{
		EnvelopePath:  *envPath,
		TrustRootPath: *trustRoot,
		CBOMPath:      *cbomPath,
		PolicyPath:    *policyPath,
		ProbePath:     *probePath,
		TLogPath:      *tlog,
	})
	if !vr.Valid {
		fmt.Fprintf(os.Stderr, "pqcverify: FAILED — %s\n", strings.Join(vr.Errors, "; "))
		os.Exit(contracts.ExitEvidenceFailure)
	}
	fmt.Printf("pqcverify: VERIFIED (keyid=%s profile=%s decision=%s checks=%s)\n",
		vr.KeyID, vr.Profile, vr.Decision, strings.Join(vr.Checks, ","))
}
