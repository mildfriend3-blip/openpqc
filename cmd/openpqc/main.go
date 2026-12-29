package main

import (
	"flag"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/openpqc/openpqc/internal/bench"
	"github.com/openpqc/openpqc/internal/bundle"
	"github.com/openpqc/openpqc/internal/conform"
	"github.com/openpqc/openpqc/internal/contracts"
	"github.com/openpqc/openpqc/internal/dashboard"
	"github.com/openpqc/openpqc/internal/evidence"
	"github.com/openpqc/openpqc/internal/gate"
	"github.com/openpqc/openpqc/internal/policy"
	"github.com/openpqc/openpqc/internal/probe"
	"github.com/openpqc/openpqc/internal/scan"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(contracts.ExitInvalidInput)
	}
	cmd := os.Args[1]
	args := os.Args[2:]
	switch cmd {
	case "scan":
		os.Exit(runScan(args))
	case "probe":
		os.Exit(runProbe(args))
	case "policy":
		os.Exit(runPolicy(args))
	case "gate":
		os.Exit(runGate(args))
	case "keygen":
		os.Exit(runKeygen(args))
	case "evidence":
		os.Exit(runEvidence(args))
	case "verify":
		os.Exit(runVerify(args))
	case "conform":
		os.Exit(runConform(args))
	case "bench":
		os.Exit(runBench(args))
	case "webhook":
		os.Exit(runWebhook(args))
	case "verify-bundle":
		os.Exit(runVerifyBundle(args))
	case "gen-corpus":
		os.Exit(runGenCorpus(args))
	case "dashboard":
		os.Exit(runDashboard(args))
	case "audit-report":
		os.Exit(runAuditReport(args))
	case "cbom-diff":
		os.Exit(runCBOMDiff(args))
	case "policy-diff":
		os.Exit(runPolicyDiff(args))
	case "portfolio":
		os.Exit(runPortfolio(args))
	case "tlog-root":
		os.Exit(runTLogRoot(args))
	case "bench-report":
		os.Exit(runBenchReport(args))
	case "version", "--version", "-v":
		fmt.Printf("openpqc v%s (schema %s)\n", contracts.ToolVersion, contracts.SchemaVersion)
	case "help", "--help", "-h":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", cmd)
		usage()
		os.Exit(contracts.ExitInvalidInput)
	}
}

func usage() {
	fmt.Println(`OpenPQC — Open Post-Quantum Migration Infrastructure (v` + contracts.ToolVersion + `)

Usage: openpqc <command> [flags]

Commands:
  scan      Discover crypto in source, configs, X.509 certs, and binaries -> CycloneDX 1.6 CBOM
  probe     Probe TLS/SSH endpoints for hybrid PQC support, downgrade risk, and drift
  policy    Evaluate CBOM/probe against NIST IR 8547, CNSA 2.0, EU/UK, or custom policy (+ SARIF)
  gate      Enforce fail-closed exit codes (0-5) and optionally emit approval-gated PR proposal
  keygen    Generate offline Ed25519 signing keypair and public trust root
  evidence  Sign DSSE v1 / in-toto v1 migration-evidence attestation (+ local transparency log)
  verify    Independently verify DSSE attestation offline (zero network, zero platform deps)
  conform   Run ML-KEM-768/1024, TLS 1.3 hybrid, and DSSE negative conformance lab (+ HTML report)
  bench          Run PQC-MigBench precision/recall/F1, downgrade & tamper benchmark against corpus
  gen-corpus     Generate a labeled multi-language 100-repo PQC-MigBench corpus
  audit-report   Export air-gapped auditor HTML report & Mermaid evidence graph
  cbom-diff      Compare baseline vs current CycloneDX 1.6 CBOM
  policy-diff    Compare baseline vs current policy output (+ PR comment markdown)
  portfolio      Aggregate policy outputs across multiple services/repos (fleet posture)
  tlog-root      Compute SHA-256 Merkle root over append-only transparency log
  bench-report   Export PQC-MigBench HTML report & reproducible PAPER_DRAFT.md
  dashboard      Generate static dashboard.html or serve live OpenPQC Command Center
  verify-bundle  Verify offline air-gap bundle zip against embedded SHA256SUMS
  webhook        Run Kubernetes ValidatingAdmissionWebhook HTTP server (AdmissionReview v1)
  version        Print OpenPQC version`)
}

func runScan(args []string) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	target := fs.String("target", ".", "directory to scan")
	out := fs.String("out", "cbom.json", "output CycloneDX CBOM path")
	adapters := fs.String("adapters", "", "comma-separated external adapter binaries (openpqc.adapter/v1)")
	binaries := fs.Bool("binaries", false, "enable best-effort binary symbol inspection")
	exclude := fs.String("exclude", "", "comma-separated file/dir names or globs to exclude")
	rulesPath := fs.String("rules", "", "optional custom regex rules JSON file")
	workers := fs.Int("workers", 0, "parallel scanner workers (0 = auto)")
	noIgnore := fs.Bool("no-ignore", false, "ignore .openpqcignore rules")
	if err := fs.Parse(args); err != nil {
		return contracts.ExitInvalidInput
	}
	cbom, err := scan.Scan(scan.Options{
		RootDir:      *target,
		Adapters:     splitCommaList(*adapters),
		ScanBinaries: *binaries,
		ExcludeNames: splitCommaList(*exclude),
		RulesPath:    *rulesPath,
		Workers:      *workers,
		NoIgnore:     *noIgnore,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "scan error:", err)
		return contracts.ExitToolError
	}
	if err := contracts.WriteJSONFile(*out, cbom); err != nil {
		fmt.Fprintln(os.Stderr, "write CBOM error:", err)
		return contracts.ExitToolError
	}
	fmt.Printf("pqcscan: %d crypto asset(s) written to %s (CycloneDX 1.6)\n", len(cbom.Components), *out)
	return contracts.ExitPass
}

func runProbe(args []string) int {
	fs := flag.NewFlagSet("probe", flag.ContinueOnError)
	targets := fs.String("targets", "", "comma-separated host:port targets")
	targetsFile := fs.String("targets-file", "", "file of newline-separated host:port targets")
	proto := fs.String("protocol", "auto", "protocol: auto, tls, ssh, ikev2")
	allowlist := fs.String("allowlist", "", "comma-separated allowed host/suffix/CIDR targets (controlled testbed)")
	concurrency := fs.Int("concurrency", 8, "maximum concurrent probes (1-64)")
	out := fs.String("out", "probe.json", "output probe report JSON")
	baseline := fs.String("baseline", "", "optional baseline probe JSON for drift detection")
	timeoutSec := fs.Int("timeout", 5, "per-target timeout in seconds")
	insecure := fs.Bool("insecure", false, "skip TLS certificate verification (lab/testbed only)")
	failClosed := fs.Bool("fail-closed", false, "exit 5 if any target is unreachable")
	if err := fs.Parse(args); err != nil {
		return contracts.ExitInvalidInput
	}
	tlist := splitCommaList(*targets)
	if *targetsFile != "" {
		fromFile, err := probe.ReadTargetsFile(*targetsFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, "read targets file error:", err)
			return contracts.ExitInvalidInput
		}
		tlist = append(tlist, fromFile...)
	}
	if len(tlist) == 0 {
		fmt.Fprintln(os.Stderr, "error: --targets or --targets-file is required")
		return contracts.ExitInvalidInput
	}
	var base *contracts.ProbeReport
	if *baseline != "" {
		var b contracts.ProbeReport
		if err := contracts.ReadJSONFile(*baseline, &b); err != nil {
			fmt.Fprintln(os.Stderr, "read baseline error:", err)
			return contracts.ExitInvalidInput
		}
		base = &b
	}
	rep := probe.Run(probe.Options{
		Targets:            tlist,
		Protocol:           *proto,
		Timeout:            time.Duration(*timeoutSec) * time.Second,
		InsecureSkipVerify: *insecure,
		RateLimitDelay:     25 * time.Millisecond,
		Concurrency:        *concurrency,
		Allowlist:          splitCommaList(*allowlist),
		Baseline:           base,
	})
	if err := contracts.WriteJSONFile(*out, rep); err != nil {
		fmt.Fprintln(os.Stderr, "write probe report error:", err)
		return contracts.ExitToolError
	}
	unreach := 0
	for _, r := range rep.Results {
		if !r.Reachable {
			unreach++
		}
		fmt.Printf("pqcprobe: %s [%s] reachable=%v hybrid=%v downgrade=%v risk=%s\n",
			r.Target, r.Protocol, r.Reachable, r.PQCHybridSupported, r.DowngradeRisk, r.QuantumRisk)
	}
	if *failClosed && unreach > 0 {
		return contracts.ExitTargetUnavail
	}
	return contracts.ExitPass
}

func runPolicy(args []string) int {
	fs := flag.NewFlagSet("policy", flag.ContinueOnError)
	cbomPath := fs.String("cbom", "", "input CycloneDX CBOM JSON")
	probePath := fs.String("probe", "", "optional probe report JSON")
	profile := fs.String("profile", "nist-ir-8547", "profile: nist-ir-8547, cnsa-2.0, eu-uk-pqc")
	customPolicy := fs.String("custom-policy", "", "optional custom policy JSON path")
	waiversPath := fs.String("waivers", "", "optional waivers JSON array path")
	criticality := fs.String("criticality", "medium", "asset criticality: low, medium, high, critical")
	exposure := fs.String("exposure", "internal", "asset exposure: internal, partner, internet")
	sensitivity := fs.String("data-sensitivity", "internal", "data sensitivity: public, internal, confidential, regulated, classified")
	retention := fs.Int("retention-years", 5, "data retention horizon in years")
	out := fs.String("out", "policy.json", "output policy decision JSON")
	sarifOut := fs.String("sarif", "", "optional SARIF 2.1.0 output path")
	regoPath := fs.String("rego", "", "optional Rego file to cross-check via opa eval if installed")
	if err := fs.Parse(args); err != nil {
		return contracts.ExitInvalidInput
	}
	if *cbomPath == "" {
		fmt.Fprintln(os.Stderr, "error: --cbom is required")
		return contracts.ExitInvalidInput
	}
	var cbom contracts.CBOM
	if err := contracts.ReadJSONFile(*cbomPath, &cbom); err != nil {
		fmt.Fprintln(os.Stderr, "read CBOM error:", err)
		return contracts.ExitInvalidInput
	}
	input := contracts.PolicyInput{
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
			fmt.Fprintln(os.Stderr, "read probe error:", err)
			return contracts.ExitInvalidInput
		}
		input.ProbeReport = &pr
	}
	if *waiversPath != "" {
		var ws []contracts.Waiver
		if err := contracts.ReadJSONFile(*waiversPath, &ws); err != nil {
			fmt.Fprintln(os.Stderr, "read waivers error:", err)
			return contracts.ExitInvalidInput
		}
		input.Waivers = ws
	}
	res, err := policy.Evaluate(input, *customPolicy, time.Now().UTC())
	if err != nil {
		fmt.Fprintln(os.Stderr, "policy eval error:", err)
		return contracts.ExitInvalidInput
	}
	if err := contracts.WriteJSONFile(*out, res); err != nil {
		fmt.Fprintln(os.Stderr, "write policy output error:", err)
		return contracts.ExitToolError
	}
	if *sarifOut != "" {
		if err := contracts.WriteJSONFile(*sarifOut, policy.ExportSARIF(res)); err != nil {
			fmt.Fprintln(os.Stderr, "write SARIF error:", err)
			return contracts.ExitToolError
		}
	}
	if *regoPath != "" {
		opaOut, used, opaErr := policy.OptionalOPAEval(*regoPath, input)
		if opaErr != nil {
			fmt.Fprintln(os.Stderr, "opa warning:", opaErr)
		} else if used {
			fmt.Println("opa cross-check:", opaOut)
		}
	}
	fmt.Printf("pqcpolicy: profile=%s decision=%s risk=%.1f errors=%d warnings=%d waived=%d safe=%d hybrid=%d -> %s\n",
		res.Profile, res.Decision, res.RiskScore, res.Summary.BlockingErrors, res.Summary.Warnings,
		res.Summary.WaivedCount, res.Summary.PQCSafeCount, res.Summary.HybridCount, *out)
	return contracts.ExitPass
}

func runGate(args []string) int {
	fs := flag.NewFlagSet("gate", flag.ContinueOnError)
	policyPath := fs.String("policy", "", "policy output JSON path")
	maxRisk := fs.Float64("max-risk", 0, "optional maximum allowed risk score (0 = disabled)")
	failOnWarn := fs.Bool("fail-on-warning", false, "treat warnings as blocking violations")
	failClosedTargets := fs.Bool("fail-closed-targets", true, "return exit 5 if probed target unreachable")
	prOut := fs.String("pr-plan", "", "optional markdown path for approval-gated migration PR proposal")
	if err := fs.Parse(args); err != nil {
		return contracts.ExitInvalidInput
	}
	if *policyPath == "" {
		fmt.Fprintln(os.Stderr, "error: --policy is required")
		return contracts.ExitInvalidInput
	}
	var po contracts.PolicyOutput
	if err := contracts.ReadJSONFile(*policyPath, &po); err != nil {
		fmt.Fprintln(os.Stderr, "read policy output error:", err)
		return contracts.ExitInvalidInput
	}
	if *prOut != "" {
		if err := os.WriteFile(*prOut, []byte(gate.GenerateMigrationPRPlan(po)), 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "write PR plan error:", err)
			return contracts.ExitToolError
		}
	}
	gr := gate.EvaluateGate(po, *maxRisk, *failOnWarn, *failClosedTargets)
	fmt.Printf("pqcgate: status=%s exit=%d — %s\n", gr.Status, gr.ExitCode, gr.Reason)
	return gr.ExitCode
}

func runKeygen(args []string) int {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	outDir := fs.String("out-dir", "keys", "directory for generated Ed25519 keypair and trust root")
	name := fs.String("name", "openpqc", "key name prefix")
	desc := fs.String("desc", "OpenPQC offline signing key", "trust root description")
	if err := fs.Parse(args); err != nil {
		return contracts.ExitInvalidInput
	}
	kp, err := evidence.GenerateKeyPair(*outDir, *name, *desc)
	if err != nil {
		fmt.Fprintln(os.Stderr, "keygen error:", err)
		return contracts.ExitEvidenceFailure
	}
	fmt.Printf("keygen: keyid=%s\n  private:   %s\n  trustroot: %s\n", kp.KeyID, kp.PrivateKeyPath, kp.TrustRootPath)
	return contracts.ExitPass
}

func runEvidence(args []string) int {
	fs := flag.NewFlagSet("evidence", flag.ContinueOnError)
	artifact := fs.String("artifact", "", "artifact/repo name")
	cbomPath := fs.String("cbom", "", "CBOM JSON path")
	policyPath := fs.String("policy", "", "policy output JSON path")
	probePath := fs.String("probe", "", "optional probe report JSON path")
	keyPath := fs.String("key", "", "Ed25519 private key JSON path")
	signerBin := fs.String("signer", "", "optional external signer binary implementing openpqc.signer/v1 (KMS/HSM/OIDC)")
	approvals := fs.String("approvals", "", "comma-separated approver identities")
	tlog := fs.String("tlog", "", "optional append-only transparency log JSONL path")
	out := fs.String("out", "evidence.dsse.json", "output DSSE envelope JSON path")
	if err := fs.Parse(args); err != nil {
		return contracts.ExitInvalidInput
	}
	if *cbomPath == "" || *policyPath == "" || (*keyPath == "" && *signerBin == "") {
		fmt.Fprintln(os.Stderr, "error: --cbom, --policy, and either --key or --signer are required")
		return contracts.ExitInvalidInput
	}
	req := evidence.SignRequest{
		ArtifactName:   *artifact,
		CBOMPath:       *cbomPath,
		PolicyPath:     *policyPath,
		ProbePath:      *probePath,
		PrivateKeyPath: *keyPath,
		Approvals:      splitCommaList(*approvals),
		TLogPath:       *tlog,
	}
	var (
		env contracts.DSSEEnvelope
		err error
	)
	if *signerBin != "" {
		signer, sErr := evidence.NewSubprocessSigner(*signerBin, 15*time.Second)
		if sErr != nil {
			fmt.Fprintln(os.Stderr, "signer init error:", sErr)
			return contracts.ExitEvidenceFailure
		}
		env, _, err = evidence.SignWithSigner(req, signer)
	} else {
		env, _, err = evidence.Sign(req)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "evidence sign error:", err)
		return contracts.ExitEvidenceFailure
	}
	if err := contracts.WriteJSONFile(*out, env); err != nil {
		fmt.Fprintln(os.Stderr, "write envelope error:", err)
		return contracts.ExitToolError
	}
	fmt.Printf("pqcevidence: signed DSSE envelope written to %s (keyid=%s)\n", *out, env.Signatures[0].KeyID)
	return contracts.ExitPass
}

func runVerify(args []string) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	envPath := fs.String("envelope", "", "DSSE envelope JSON path")
	trustRoot := fs.String("trust-root", "", "public trust root JSON path, comma-separated paths, or directory")
	cbomPath := fs.String("cbom", "", "optional CBOM JSON to verify digest binding")
	policyPath := fs.String("policy", "", "optional policy output JSON to verify binding")
	probePath := fs.String("probe", "", "optional probe report JSON to verify binding")
	tlog := fs.String("tlog", "", "optional transparency log JSONL to verify chain and inclusion")
	if err := fs.Parse(args); err != nil {
		return contracts.ExitInvalidInput
	}
	if *envPath == "" || *trustRoot == "" {
		fmt.Fprintln(os.Stderr, "error: --envelope and --trust-root are required")
		return contracts.ExitInvalidInput
	}
	roots, err := evidence.ExpandTrustRoots(*trustRoot)
	if err != nil {
		fmt.Fprintln(os.Stderr, "pqcverify: trust-root error:", err)
		return contracts.ExitEvidenceFailure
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
		return contracts.ExitEvidenceFailure
	}
	fmt.Printf("pqcverify: VERIFIED (keyid=%s profile=%s decision=%s checks=%s)\n",
		vr.KeyID, vr.Profile, vr.Decision, strings.Join(vr.Checks, ","))
	return contracts.ExitPass
}

func runConform(args []string) int {
	fs := flag.NewFlagSet("conform", flag.ContinueOnError)
	out := fs.String("out", "conformance.json", "output conformance JSON report")
	htmlOut := fs.String("html", "", "optional self-contained HTML report path")
	if err := fs.Parse(args); err != nil {
		return contracts.ExitInvalidInput
	}
	rep := conform.Run()
	if err := contracts.WriteJSONFile(*out, rep); err != nil {
		fmt.Fprintln(os.Stderr, "write conformance JSON error:", err)
		return contracts.ExitToolError
	}
	if *htmlOut != "" {
		if err := os.WriteFile(*htmlOut, []byte(conform.RenderHTML(rep)), 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "write conformance HTML error:", err)
			return contracts.ExitToolError
		}
	}
	fmt.Printf("pqcconform: %d/%d passed (%d failed) -> %s\n", rep.Summary.Passed, rep.Summary.Total, rep.Summary.Failed, *out)
	if rep.Summary.Failed > 0 {
		return contracts.ExitToolError
	}
	return contracts.ExitPass
}

func runBench(args []string) int {
	fs := flag.NewFlagSet("bench", flag.ContinueOnError)
	corpus := fs.String("corpus", "", "labeled corpus directory")
	truth := fs.String("truth", "", "ground truth JSON file")
	out := fs.String("out", "bench.json", "output benchmark JSON report")
	if err := fs.Parse(args); err != nil {
		return contracts.ExitInvalidInput
	}
	if *corpus == "" || *truth == "" {
		fmt.Fprintln(os.Stderr, "error: --corpus and --truth are required")
		return contracts.ExitInvalidInput
	}
	rep, err := bench.Run(*corpus, *truth)
	if err != nil {
		fmt.Fprintln(os.Stderr, "bench error:", err)
		return contracts.ExitToolError
	}
	if err := contracts.WriteJSONFile(*out, rep); err != nil {
		fmt.Fprintln(os.Stderr, "write bench error:", err)
		return contracts.ExitToolError
	}
	m := rep.Metrics
	fmt.Printf("pqcbench: P=%.3f R=%.3f F1=%.3f FPR=%.3f (TP=%d FP=%d FN=%d) downgrade=%v tamper=%d/%d scan=%dms\n",
		m.Precision, m.Recall, m.F1, m.FalsePositiveRate, m.TruePositives, m.FalsePositives, m.FalseNegatives,
		m.DowngradeDetected, m.TamperRejectedCount, m.TamperTotalCount, m.ScanDurationMs)
	return contracts.ExitPass
}

func runWebhook(args []string) int {
	fs := flag.NewFlagSet("webhook", flag.ContinueOnError)
	addr := fs.String("addr", ":8443", "listen address")
	profile := fs.String("profile", "", "required policy profile (optional)")
	trustRoot := fs.String("trust-root", "", "optional Ed25519 trust root JSON/dir to cryptographically verify openpqc.dev/envelope")
	tlsCert := fs.String("tls-cert", "", "TLS cert path (for Kubernetes HTTPS webhook)")
	tlsKey := fs.String("tls-key", "", "TLS key path")
	if err := fs.Parse(args); err != nil {
		return contracts.ExitInvalidInput
	}
	var roots []string
	if strings.TrimSpace(*trustRoot) != "" {
		var err error
		roots, err = evidence.ExpandTrustRoots(*trustRoot)
		if err != nil {
			fmt.Fprintln(os.Stderr, "webhook trust-root error:", err)
			return contracts.ExitInvalidInput
		}
	}
	srv := &http.Server{
		Addr:              *addr,
		Handler:           gate.NewWebhookMuxWithTrustRoots(*profile, roots),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	fmt.Printf("openpqc webhook listening on %s (requiredProfile=%q trustRoots=%d)\n", *addr, *profile, len(roots))
	var err error
	if *tlsCert != "" && *tlsKey != "" {
		err = srv.ListenAndServeTLS(*tlsCert, *tlsKey)
	} else {
		err = srv.ListenAndServe()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "webhook error:", err)
		return contracts.ExitToolError
	}
	return contracts.ExitPass
}

func runPortfolio(args []string) int {
	fs := flag.NewFlagSet("portfolio", flag.ContinueOnError)
	dir := fs.String("dir", "demo-output", "directory tree containing policy*.json outputs")
	out := fs.String("out", "portfolio.json", "output fleet portfolio JSON")
	htmlOut := fs.String("html", "", "optional HTML portfolio report")
	if err := fs.Parse(args); err != nil {
		return contracts.ExitInvalidInput
	}
	rep, err := policy.AggregatePortfolio(*dir, time.Now().UTC())
	if err != nil {
		fmt.Fprintln(os.Stderr, "portfolio error:", err)
		return contracts.ExitInvalidInput
	}
	if err := contracts.WriteJSONFile(*out, rep); err != nil {
		fmt.Fprintln(os.Stderr, "write portfolio JSON error:", err)
		return contracts.ExitToolError
	}
	if *htmlOut != "" {
		if err := os.WriteFile(*htmlOut, []byte(policy.RenderPortfolioHTML(rep)), 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "write portfolio HTML error:", err)
			return contracts.ExitToolError
		}
	}
	fmt.Printf("portfolio: services=%d readiness=%.1f%% avgRisk=%.1f pass=%d waived=%d fail=%d -> %s\n",
		rep.ServiceCount, rep.ReadinessPercent, rep.AverageRiskScore, rep.PassCount, rep.WaivedCount, rep.FailCount, *out)
	return contracts.ExitPass
}

func runVerifyBundle(args []string) int {
	fs := flag.NewFlagSet("verify-bundle", flag.ContinueOnError)
	bundlePath := fs.String("bundle", "", "air-gap bundle zip path")
	if err := fs.Parse(args); err != nil {
		return contracts.ExitInvalidInput
	}
	if *bundlePath == "" {
		fmt.Fprintln(os.Stderr, "error: --bundle is required")
		return contracts.ExitInvalidInput
	}
	vr := bundle.VerifyZipBundle(*bundlePath)
	if !vr.Valid {
		fmt.Fprintf(os.Stderr, "verify-bundle: FAILED — %s\n", strings.Join(vr.Errors, "; "))
		return contracts.ExitEvidenceFailure
	}
	fmt.Printf("verify-bundle: VERIFIED (%d files matched SHA256SUMS)\n", vr.Checked)
	return contracts.ExitPass
}

func runGenCorpus(args []string) int {
	fs := flag.NewFlagSet("gen-corpus", flag.ContinueOnError)
	outDir := fs.String("out", "examples/migbench-100", "output directory for generated corpus")
	count := fs.Int("count", 100, "number of synthetic multi-language repos to generate")
	if err := fs.Parse(args); err != nil {
		return contracts.ExitInvalidInput
	}
	gtPath, err := bench.GenerateCorpus(*outDir, *count)
	if err != nil {
		fmt.Fprintln(os.Stderr, "gen-corpus error:", err)
		return contracts.ExitToolError
	}
	fmt.Printf("gen-corpus: generated %d labeled repos -> %s (truth: %s)\n", *count, *outDir, gtPath)
	return contracts.ExitPass
}

func runDashboard(args []string) int {
	fs := flag.NewFlagSet("dashboard", flag.ContinueOnError)
	dir := fs.String("dir", "demo-output", "directory containing cbom.json, policy.json, conformance.json, bench.json")
	out := fs.String("out", "", "write standalone offline dashboard.html instead of serving HTTP")
	addr := fs.String("addr", "127.0.0.1:8080", "listen address when serving live HTTP dashboard")
	if err := fs.Parse(args); err != nil {
		return contracts.ExitInvalidInput
	}
	if *out != "" {
		if err := dashboard.WriteStaticHTML(*dir, *out); err != nil {
			fmt.Fprintln(os.Stderr, "dashboard render error:", err)
			return contracts.ExitToolError
		}
		fmt.Printf("dashboard: standalone offline HTML written to %s\n", *out)
		return contracts.ExitPass
	}
	fmt.Printf("openpqc dashboard serving %s at http://%s\n", *dir, *addr)
	srv := &http.Server{
		Addr:              *addr,
		Handler:           dashboard.NewMux(*dir),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	if err := srv.ListenAndServe(); err != nil {
		fmt.Fprintln(os.Stderr, "dashboard server error:", err)
		return contracts.ExitToolError
	}
	return contracts.ExitPass
}

func splitCommaList(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func runAuditReport(args []string) int {
	fs := flag.NewFlagSet("audit-report", flag.ContinueOnError)
	envPath := fs.String("envelope", "", "DSSE envelope JSON path")
	trustRoot := fs.String("trust-root", "", "trust root JSON path")
	cbomPath := fs.String("cbom", "", "optional CBOM JSON path")
	policyPath := fs.String("policy", "", "optional policy JSON path")
	tlog := fs.String("tlog", "", "optional transparency log path")
	htmlOut := fs.String("html", "audit-report.html", "output auditor HTML report")
	mmdOut := fs.String("mermaid", "", "optional Mermaid flowchart output path")
	if err := fs.Parse(args); err != nil {
		return contracts.ExitInvalidInput
	}
	if *envPath == "" || *trustRoot == "" {
		fmt.Fprintln(os.Stderr, "error: --envelope and --trust-root are required")
		return contracts.ExitInvalidInput
	}
	var env contracts.DSSEEnvelope
	if err := contracts.ReadJSONFile(*envPath, &env); err != nil {
		fmt.Fprintln(os.Stderr, "read envelope error:", err)
		return contracts.ExitInvalidInput
	}
	vr := evidence.Verify(evidence.VerifyRequest{
		EnvelopePath:  *envPath,
		TrustRootPath: *trustRoot,
		CBOMPath:      *cbomPath,
		PolicyPath:    *policyPath,
		TLogPath:      *tlog,
	})
	if err := os.WriteFile(*htmlOut, []byte(evidence.RenderAuditHTML(env, vr)), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, "write audit HTML error:", err)
		return contracts.ExitToolError
	}
	if *mmdOut != "" {
		mmd, err := evidence.ExportGraphMermaid(env)
		if err != nil {
			fmt.Fprintln(os.Stderr, "export mermaid error:", err)
			return contracts.ExitToolError
		}
		if err := os.WriteFile(*mmdOut, []byte(mmd), 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "write mermaid error:", err)
			return contracts.ExitToolError
		}
	}
	fmt.Printf("audit-report: valid=%v -> %s\n", vr.Valid, *htmlOut)
	if !vr.Valid {
		return contracts.ExitEvidenceFailure
	}
	return contracts.ExitPass
}

func runCBOMDiff(args []string) int {
	fs := flag.NewFlagSet("cbom-diff", flag.ContinueOnError)
	base := fs.String("baseline", "", "baseline CBOM JSON")
	cur := fs.String("current", "", "current CBOM JSON")
	out := fs.String("out", "", "optional output JSON path")
	if err := fs.Parse(args); err != nil {
		return contracts.ExitInvalidInput
	}
	if *base == "" || *cur == "" {
		fmt.Fprintln(os.Stderr, "error: --baseline and --current are required")
		return contracts.ExitInvalidInput
	}
	var b, c contracts.CBOM
	if err := contracts.ReadJSONFile(*base, &b); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return contracts.ExitInvalidInput
	}
	if err := contracts.ReadJSONFile(*cur, &c); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return contracts.ExitInvalidInput
	}
	d := scan.DiffCBOM(b, c)
	if *out != "" {
		_ = contracts.WriteJSONFile(*out, d)
	}
	fmt.Printf("cbom-diff: +%d added, -%d removed, %d unchanged\n", len(d.Added), len(d.Removed), d.Same)
	return contracts.ExitPass
}

func runPolicyDiff(args []string) int {
	fs := flag.NewFlagSet("policy-diff", flag.ContinueOnError)
	base := fs.String("baseline", "", "baseline policy JSON")
	cur := fs.String("current", "", "current policy JSON")
	commentOut := fs.String("comment-out", "", "optional PR comment markdown path")
	if err := fs.Parse(args); err != nil {
		return contracts.ExitInvalidInput
	}
	if *base == "" || *cur == "" {
		fmt.Fprintln(os.Stderr, "error: --baseline and --current are required")
		return contracts.ExitInvalidInput
	}
	var b, c contracts.PolicyOutput
	if err := contracts.ReadJSONFile(*base, &b); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return contracts.ExitInvalidInput
	}
	if err := contracts.ReadJSONFile(*cur, &c); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return contracts.ExitInvalidInput
	}
	d := policy.DiffPolicy(b, c)
	if *commentOut != "" {
		_ = os.WriteFile(*commentOut, []byte(policy.RenderPRComment(d)), 0o644)
	}
	fmt.Printf("policy-diff: %s -> %s (risk delta %+.1f, +%d new, -%d resolved)\n",
		d.BaselineDecision, d.CurrentDecision, d.RiskDelta, len(d.NewFindings), len(d.ResolvedFindings))
	return contracts.ExitPass
}

func runTLogRoot(args []string) int {
	fs := flag.NewFlagSet("tlog-root", flag.ContinueOnError)
	tlog := fs.String("tlog", "", "transparency log JSONL path")
	if err := fs.Parse(args); err != nil {
		return contracts.ExitInvalidInput
	}
	if *tlog == "" {
		fmt.Fprintln(os.Stderr, "error: --tlog is required")
		return contracts.ExitInvalidInput
	}
	root, n, err := evidence.TLogMerkleRoot(*tlog)
	if err != nil {
		fmt.Fprintln(os.Stderr, "tlog-root error:", err)
		return contracts.ExitEvidenceFailure
	}
	fmt.Printf("tlog-root: entries=%d merkleRoot=sha256:%s\n", n, root)
	return contracts.ExitPass
}

func runBenchReport(args []string) int {
	fs := flag.NewFlagSet("bench-report", flag.ContinueOnError)
	in := fs.String("in", "", "bench.json input path")
	htmlOut := fs.String("html", "", "optional HTML output path")
	paperOut := fs.String("paper", "", "optional Markdown paper draft output path")
	if err := fs.Parse(args); err != nil {
		return contracts.ExitInvalidInput
	}
	if *in == "" {
		fmt.Fprintln(os.Stderr, "error: --in is required")
		return contracts.ExitInvalidInput
	}
	var rep contracts.BenchReport
	if err := contracts.ReadJSONFile(*in, &rep); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return contracts.ExitInvalidInput
	}
	if *htmlOut != "" {
		if err := os.WriteFile(*htmlOut, []byte(bench.RenderHTML(rep)), 0o644); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return contracts.ExitToolError
		}
	}
	if *paperOut != "" {
		if err := os.WriteFile(*paperOut, []byte(bench.RenderPaperMarkdown(rep)), 0o644); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return contracts.ExitToolError
		}
	}
	fmt.Printf("bench-report: generated reports from %s\n", *in)
	return contracts.ExitPass
}
