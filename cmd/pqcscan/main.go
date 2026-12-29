package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/openpqc/openpqc/internal/contracts"
	"github.com/openpqc/openpqc/internal/scan"
)

func main() {
	target := flag.String("target", ".", "directory to scan")
	out := flag.String("out", "cbom.json", "output CycloneDX 1.6 CBOM path")
	adapters := flag.String("adapters", "", "comma-separated adapter binaries (openpqc.adapter/v1)")
	binaries := flag.Bool("binaries", false, "enable best-effort binary inspection")
	exclude := flag.String("exclude", "", "comma-separated file/dir names or globs to exclude")
	rulesPath := flag.String("rules", "", "optional custom regex rules JSON file")
	workers := flag.Int("workers", 0, "parallel scanner workers (0 = auto)")
	noIgnore := flag.Bool("no-ignore", false, "ignore .openpqcignore rules")
	flag.Parse()

	cbom, err := scan.Scan(scan.Options{
		RootDir:      *target,
		Adapters:     splitComma(*adapters),
		ScanBinaries: *binaries,
		ExcludeNames: splitComma(*exclude),
		RulesPath:    *rulesPath,
		Workers:      *workers,
		NoIgnore:     *noIgnore,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(contracts.ExitToolError)
	}
	if err := contracts.WriteJSONFile(*out, cbom); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(contracts.ExitToolError)
	}
	fmt.Printf("pqcscan: %d crypto asset(s) -> %s\n", len(cbom.Components), *out)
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
