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
	adapters := flag.String("adapters", "", "comma-separated adapter binaries")
	binaries := flag.Bool("binaries", false, "enable best-effort binary inspection")
	flag.Parse()

	var list []string
	if strings.TrimSpace(*adapters) != "" {
		for _, a := range strings.Split(*adapters, ",") {
			if a = strings.TrimSpace(a); a != "" {
				list = append(list, a)
			}
		}
	}
	cbom, err := scan.Scan(scan.Options{RootDir: *target, Adapters: list, ScanBinaries: *binaries})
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
