package conform_test

import (
	"strings"
	"testing"

	"github.com/openpqc/openpqc/internal/conform"
)

func TestConformanceSuiteAndHTMLReport(t *testing.T) {
	rep := conform.Run()
	if rep.Summary.Total < 21 || rep.Summary.Failed != 0 || rep.Summary.Passed != rep.Summary.Total {
		t.Fatalf("expected all >=21 conformance checks to pass, got %+v", rep.Summary)
	}
	html := conform.RenderHTML(rep)
	if !strings.Contains(html, "OpenPQC Conformance") || !strings.Contains(html, "CF-MLKEM768-01") {
		t.Fatal("missing conformance report content")
	}
}
