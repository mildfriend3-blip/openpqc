package bench_test

import (
	"path/filepath"
	"testing"

	"github.com/openpqc/openpqc/internal/bench"
)

func TestGenerateCorpusAndRunBench(t *testing.T) {
	corpusDir := filepath.Join(t.TempDir(), "corpus")
	gtPath, err := bench.GenerateCorpus(corpusDir, 10)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := bench.Run(corpusDir, gtPath)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Metrics.Precision < 0.99 || rep.Metrics.Recall != 1.0 || rep.Metrics.F1 < 0.99 || !rep.Metrics.DowngradeDetected {
		t.Fatalf("unexpected PQC-MigBench metrics on generated corpus: %+v", rep.Metrics)
	}
}
