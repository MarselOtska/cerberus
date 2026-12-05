package app

import (
	"context"
	"io"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/MarselOtska/cerberus/internal/decide"
)

// TestScanResult checks that ScanResult hands back the rule IDs the scan
// printed and the same verdict, for the harness that cannot parse terminal
// output (CerberusBench, ADR 0013).
func TestScanResult(t *testing.T) {
	t.Parallel()

	dir := agentRepo(t)

	res, err := ScanResult(context.Background(), ScanOptions{Dir: dir, Base: "main", Head: "change", NoScanners: true}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}

	var ids []string
	for _, f := range res.Findings {
		ids = append(ids, f.RuleID)
	}

	got := struct {
		Outcome decide.Outcome
		Rules   []string
		Skipped bool
	}{res.Outcome, ids, res.ScannersSkipped}
	want := struct {
		Outcome decide.Outcome
		Rules   []string
		Skipped bool
	}{decide.Advise, []string{"AGT-002"}, true}

	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("ScanResult (-want +got):\n%s", diff)
	}
}
