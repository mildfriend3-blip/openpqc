package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/openpqc/openpqc/internal/contracts"
	"github.com/openpqc/openpqc/internal/probe"
)

func main() {
	targets := flag.String("targets", "", "comma-separated host:port targets")
	targetsFile := flag.String("targets-file", "", "file of newline-separated host:port targets")
	proto := flag.String("protocol", "auto", "protocol: auto, tls, ssh, ikev2")
	allowlist := flag.String("allowlist", "", "comma-separated allowed host/suffix/CIDR targets")
	concurrency := flag.Int("concurrency", 8, "maximum concurrent probes (1-64)")
	out := flag.String("out", "probe.json", "output report JSON")
	baseline := flag.String("baseline", "", "optional baseline probe JSON for drift detection")
	timeoutSec := flag.Int("timeout", 5, "timeout seconds")
	insecure := flag.Bool("insecure", false, "skip TLS cert verification")
	failClosed := flag.Bool("fail-closed", false, "exit 5 if target unreachable")
	flag.Parse()

	tlist := splitComma(*targets)
	if *targetsFile != "" {
		fromFile, err := probe.ReadTargetsFile(*targetsFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(contracts.ExitInvalidInput)
		}
		tlist = append(tlist, fromFile...)
	}
	if len(tlist) == 0 {
		fmt.Fprintln(os.Stderr, "--targets or --targets-file required")
		os.Exit(contracts.ExitInvalidInput)
	}
	var base *contracts.ProbeReport
	if *baseline != "" {
		var b contracts.ProbeReport
		if err := contracts.ReadJSONFile(*baseline, &b); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(contracts.ExitInvalidInput)
		}
		base = &b
	}
	rep := probe.Run(probe.Options{
		Targets:            tlist,
		Protocol:           *proto,
		Timeout:            time.Duration(*timeoutSec) * time.Second,
		InsecureSkipVerify: *insecure,
		Concurrency:        *concurrency,
		Allowlist:          splitComma(*allowlist),
		Baseline:           base,
	})
	if err := contracts.WriteJSONFile(*out, rep); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(contracts.ExitToolError)
	}
	unreach := 0
	for _, r := range rep.Results {
		if !r.Reachable {
			unreach++
		}
	}
	fmt.Printf("pqcprobe: %d target(s) -> %s (unreachable=%d)\n", len(rep.Results), *out, unreach)
	if *failClosed && unreach > 0 {
		os.Exit(contracts.ExitTargetUnavail)
	}
}

func splitComma(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
