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
	trustRoot := flag.String("trust-root", "", "public trust root JSON path, comma-separated paths, or directory")
	cbomPath := flag.String("cbom", "", "optional CBOM JSON path")
	policyPath := flag.String("policy", "", "optional policy output JSON path")
	probePath := flag.String("probe", "", "optional probe report JSON path")
	tlog := flag.String("tlog", "", "optional transparency log JSONL path")
	flag.Parse()

	if *envPath == "" || *trustRoot == "" {
		fmt.Fprintln(os.Stderr, "usage: pqcverify --envelope <file> --trust-root <file|csv|dir> [--cbom <file>] [--policy <file>] [--probe <file>] [--tlog <file>]")
		os.Exit(contracts.ExitInvalidInput)
	}
	roots, err := evidence.ExpandTrustRoots(*trustRoot)
	if err != nil {
		fmt.Fprintln(os.Stderr, "pqcverify: trust-root error:", err)
		os.Exit(contracts.ExitEvidenceFailure)
	}
	vr := evidence.VerifyWithAnyTrustRootFull(evidence.VerifyRequest{
		EnvelopePath: *envPath,
		CBOMPath:     *cbomPath,
		PolicyPath:   *policyPath,
		ProbePath:    *probePath,
		TLogPath:     *tlog,
	}, roots)
	if !vr.Valid {
		fmt.Fprintf(os.Stderr, "pqcverify: FAILED — %s\n", strings.Join(vr.Errors, "; "))
		os.Exit(contracts.ExitEvidenceFailure)
	}
	fmt.Printf("pqcverify: VERIFIED (keyid=%s profile=%s decision=%s checks=%s)\n",
		vr.KeyID, vr.Profile, vr.Decision, strings.Join(vr.Checks, ","))
}
