package app

import (
	"bytes"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"

	"github.com/MarselOtska/cerberus/internal/config"
	"github.com/MarselOtska/cerberus/internal/decide"
	"github.com/MarselOtska/cerberus/internal/review"
)

// TestScanFailOnPrecedence pins who sets the threshold: --fail-on when it was
// given, else the base branch's fail_on, else high. agentRepo's change is one
// medium finding, so the outcome shows which threshold applied.
func TestScanFailOnPrecedence(t *testing.T) {
	t.Parallel()

	type result struct {
		Outcome decide.Outcome
		Err     error
	}

	tests := []struct {
		name      string
		config    string
		failOn    review.Severity
		failOnSet bool
		want      result
	}{
		{name: "no config is high", config: "", want: result{Outcome: decide.Advise, Err: nil}},
		{name: "config none", config: "version: 1\nfail_on: none\n", want: result{Outcome: decide.Advise, Err: nil}},
		{name: "config medium", config: "version: 1\nfail_on: medium\n", want: result{Outcome: decide.Fail, Err: nil}},
		{
			name: "flag over config none", config: "version: 1\nfail_on: none\n",
			failOn: review.SeverityMedium, failOnSet: true, want: result{Outcome: decide.Fail, Err: nil},
		},
		{
			name: "flag over config medium", config: "version: 1\nfail_on: medium\n",
			failOn: 0, failOnSet: true, want: result{Outcome: decide.Advise, Err: nil},
		},
		{
			// The flag does not excuse a broken config: it may be what the
			// owner meant to tighten, so the scan stops (D6).
			name: "broken config with flag", config: "version: 1\nfail_on: [high\n",
			failOn: review.SeverityHigh, failOnSet: true, want: result{Outcome: 0, Err: config.ErrSyntax},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			dir := agentRepo(t)
			if tc.config != "" {
				// On main after the branch point, so only the base tip holds it.
				gitRun(t, dir, "checkout", "-q", "main")
				writeTestFile(t, dir, configPath, []byte(tc.config))
				commitAll(t, dir, "config")
				gitRun(t, dir, "checkout", "-q", "change")
			}

			outcome, err := Scan(t.Context(), ScanOptions{
				Dir: dir, Base: "main", Head: "change", FailOn: tc.failOn, FailOnSet: tc.failOnSet, Trace: "", Timeout: 0,
			}, &bytes.Buffer{})

			got := result{Outcome: outcome, Err: err}
			if diff := cmp.Diff(tc.want, got, cmpopts.EquateErrors()); diff != "" {
				t.Errorf("Scan() mismatch (-want +got):\n%s\nerror: %v", diff, err)
			}
		})
	}
}
