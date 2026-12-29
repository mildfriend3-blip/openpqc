package bench

import (
	"fmt"
	"strings"
	"time"

	"github.com/openpqc/openpqc/internal/conform"
	"github.com/openpqc/openpqc/internal/contracts"
	"github.com/openpqc/openpqc/internal/policy"
	"github.com/openpqc/openpqc/internal/scan"
)

type GroundTruth struct {
	Items []GroundTruthItem `json:"items"`
}

type GroundTruthItem struct {
	Location string `json:"location"` // relative slash path
	Family   string `json:"family"`
}

// Run executes PQC-MigBench against corpusDir using groundTruthPath.
func Run(corpusDir, groundTruthPath string) (contracts.BenchReport, error) {
	var gt GroundTruth
	if err := contracts.ReadJSONFile(groundTruthPath, &gt); err != nil {
		return contracts.BenchReport{}, fmt.Errorf("read ground truth: %w", err)
	}

	t0 := time.Now()
	cbom, err := scan.Scan(scan.Options{
		RootDir:      corpusDir,
		ExcludeNames: []string{"ground-truth.json", "waivers.json"},
		NoIgnore:     true,
	})
	scanMs := time.Since(t0).Milliseconds()
	if err != nil {
		return contracts.BenchReport{}, err
	}

	t1 := time.Now()
	_, err = policy.Evaluate(contracts.PolicyInput{
		SchemaVersion: contracts.SchemaVersion,
		Profile:       "nist-ir-8547",
		CBOM:          cbom,
	}, "", time.Now().UTC())
	polMs := time.Since(t1).Milliseconds()
	if err != nil {
		return contracts.BenchReport{}, err
	}

	gtSet := map[string]bool{}
	for _, it := range gt.Items {
		gtSet[strings.ToLower(it.Location+"|"+it.Family)] = true
	}

	detSet := map[string]bool{}
	for _, c := range cbom.Components {
		if c.Evidence == nil || len(c.Evidence.Occurrences) == 0 {
			continue
		}
		loc := c.Evidence.Occurrences[0].Location
		fam := contracts.GetProperty(c.Properties, "openpqc:family")
		detSet[strings.ToLower(loc+"|"+fam)] = true
	}

	var cases []contracts.BenchCase
	tp, fp, fn := 0, 0, 0
	for k := range detSet {
		parts := strings.SplitN(k, "|", 2)
		if gtSet[k] {
			tp++
			cases = append(cases, contracts.BenchCase{Location: parts[0], Algorithm: parts[1], Status: "tp"})
		} else {
			fp++
			cases = append(cases, contracts.BenchCase{Location: parts[0], Algorithm: parts[1], Status: "fp"})
		}
	}
	for k := range gtSet {
		if !detSet[k] {
			parts := strings.SplitN(k, "|", 2)
			fn++
			cases = append(cases, contracts.BenchCase{Location: parts[0], Algorithm: parts[1], Status: "fn"})
		}
	}

	prec := safeDiv(float64(tp), float64(tp+fp))
	rec := safeDiv(float64(tp), float64(tp+fn))
	f1 := safeDiv(2*prec*rec, prec+rec)
	fpr := safeDiv(float64(fp), float64(tp+fp))

	// Run conformance subset to measure downgrade detection & tamper rejection.
	t2 := time.Now()
	cf := conform.Run()
	verMs := time.Since(t2).Milliseconds()
	downgradeOK := false
	tamperTotal, tamperRej := 0, 0
	for _, t := range cf.Tests {
		if t.ID == "CF-TLS-DOWNGRADE-01" && t.Passed {
			downgradeOK = true
		}
		if t.Category == "negative" {
			tamperTotal++
			if t.Passed {
				tamperRej++
			}
		}
	}

	return contracts.BenchReport{
		SchemaVersion: contracts.SchemaVersion,
		Timestamp:     contracts.NowRFC3339(),
		CorpusPath:    corpusDir,
		Metrics: contracts.BenchMetrics{
			GroundTruthItems:    len(gtSet),
			DetectedItems:       len(detSet),
			TruePositives:       tp,
			FalsePositives:      fp,
			FalseNegatives:      fn,
			Precision:           round3(prec),
			Recall:              round3(rec),
			F1:                  round3(f1),
			FalsePositiveRate:   round3(fpr),
			ScanDurationMs:      scanMs,
			PolicyDurationMs:    polMs,
			VerifyDurationMs:    verMs,
			DowngradeDetected:   downgradeOK,
			TamperRejectedCount: tamperRej,
			TamperTotalCount:    tamperTotal,
		},
		Cases: cases,
	}, nil
}

func safeDiv(a, b float64) float64 {
	if b == 0 {
		return 0
	}
	return a / b
}

func round3(v float64) float64 {
	return float64(int(v*1000+0.5)) / 1000
}
