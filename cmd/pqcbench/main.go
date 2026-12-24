package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/openpqc/openpqc/internal/bench"
	"github.com/openpqc/openpqc/internal/contracts"
)

func main() {
	corpus := flag.String("corpus", "", "corpus dir")
	truth := flag.String("truth", "", "ground truth JSON")
	out := flag.String("out", "bench.json", "benchmark report JSON")
	flag.Parse()
	if *corpus == "" || *truth == "" {
		fmt.Fprintln(os.Stderr, "--corpus and --truth required")
		os.Exit(contracts.ExitInvalidInput)
	}
	rep, err := bench.Run(*corpus, *truth)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(contracts.ExitToolError)
	}
	if err := contracts.WriteJSONFile(*out, rep); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(contracts.ExitToolError)
	}
	fmt.Printf("pqcbench: F1=%.3f P=%.3f R=%.3f -> %s\n", rep.Metrics.F1, rep.Metrics.Precision, rep.Metrics.Recall, *out)
}
