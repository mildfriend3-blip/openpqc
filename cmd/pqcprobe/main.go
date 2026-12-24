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
	proto := flag.String("protocol", "auto", "auto, tls, ssh")
	out := flag.String("out", "probe.json", "output report JSON")
	timeoutSec := flag.Int("timeout", 5, "timeout seconds")
	insecure := flag.Bool("insecure", false, "skip TLS cert verification")
	failClosed := flag.Bool("fail-closed", false, "exit 5 if target unreachable")
	flag.Parse()

	if strings.TrimSpace(*targets) == "" {
		fmt.Fprintln(os.Stderr, "--targets required")
		os.Exit(contracts.ExitInvalidInput)
	}
	var list []string
	for _, t := range strings.Split(*targets, ",") {
		if t = strings.TrimSpace(t); t != "" {
			list = append(list, t)
		}
	}
	rep := probe.Run(probe.Options{Targets: list, Protocol: *proto, Timeout: time.Duration(*timeoutSec) * time.Second, InsecureSkipVerify: *insecure})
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
