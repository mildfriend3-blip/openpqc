package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/openpqc/openpqc/internal/conform"
	"github.com/openpqc/openpqc/internal/contracts"
)

func main() {
	out := flag.String("out", "conformance.json", "conformance JSON report")
	htmlOut := flag.String("html", "", "optional HTML report")
	flag.Parse()
	rep := conform.Run()
	if err := contracts.WriteJSONFile(*out, rep); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(contracts.ExitToolError)
	}
	if *htmlOut != "" {
		_ = os.WriteFile(*htmlOut, []byte(conform.RenderHTML(rep)), 0o644)
	}
	fmt.Printf("pqcconform: %d/%d passed -> %s\n", rep.Summary.Passed, rep.Summary.Total, *out)
	if rep.Summary.Failed > 0 {
		os.Exit(contracts.ExitToolError)
	}
}
