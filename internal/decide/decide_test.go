package decide_test

import (
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/MarselOtska/cerberus/internal/decide"
	"github.com/MarselOtska/cerberus/internal/review"
)

func findings(sevs ...review.Severity) []review.Finding {
	out := make([]review.Finding, 0, len(sevs))
	for _, s := range sevs {
		out = append(out, review.Finding{RuleID: "T", Severity: s})
	}

	return out
}

func TestDecide(t *testing.T) {
	t.Parallel()

	const unknown review.Severity = 0

	tests := []struct {
		name     string
		findings []review.Finding
		failOn   review.Severity
		want     decide.Outcome
	}{
		{name: "nil findings", findings: nil, failOn: review.SeverityHigh, want: decide.Pass},
		{name: "empty findings", findings: findings(), failOn: review.SeverityLow, want: decide.Pass},
		{name: "no findings in advise mode", findings: nil, failOn: 0, want: decide.Pass},
		{name: "below threshold", findings: findings(review.SeverityMedium), failOn: review.SeverityHigh, want: decide.Advise},
		{name: "at threshold", findings: findings(review.SeverityHigh), failOn: review.SeverityHigh, want: decide.Fail},
		{name: "above threshold", findings: findings(review.SeverityCritical), failOn: review.SeverityHigh, want: decide.Fail},
		{
			name:     "one of many at threshold",
			findings: findings(review.SeverityLow, review.SeverityLow, review.SeverityMedium),
			failOn:   review.SeverityMedium,
			want:     decide.Fail,
		},
		{name: "advise mode never fails", findings: findings(review.SeverityCritical), failOn: 0, want: decide.Advise},
		{name: "advise mode with unknown", findings: findings(unknown), failOn: 0, want: decide.Advise},
		// A finding without a severity is a rule bug; it must not pass under
		// the threshold.
		{name: "unknown fails closed at low", findings: findings(unknown), failOn: review.SeverityLow, want: decide.Fail},
		{name: "unknown fails closed at high", findings: findings(unknown), failOn: review.SeverityHigh, want: decide.Fail},
		{name: "out of range severity", findings: findings(99), failOn: review.SeverityHigh, want: decide.Fail},
		{name: "negative severity", findings: findings(-1), failOn: review.SeverityCritical, want: decide.Fail},
		{name: "invalid threshold", findings: findings(review.SeverityLow), failOn: 99, want: decide.Fail},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if diff := cmp.Diff(tc.want, decide.Decide(tc.findings, tc.failOn)); diff != "" {
				t.Errorf("Decide() mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestOutcome(t *testing.T) {
	t.Parallel()

	type got struct {
		String string
		Blocks bool
	}

	tests := []struct {
		in   decide.Outcome
		want got
	}{
		{in: decide.Pass, want: got{String: "pass", Blocks: false}},
		{in: decide.Advise, want: got{String: "advise", Blocks: false}},
		{in: decide.Fail, want: got{String: "fail", Blocks: true}},
		{in: 0, want: got{String: "unknown", Blocks: true}},
		{in: 42, want: got{String: "unknown", Blocks: true}},
	}

	for _, tc := range tests {
		t.Run(tc.want.String, func(t *testing.T) {
			t.Parallel()

			if diff := cmp.Diff(tc.want, got{String: tc.in.String(), Blocks: tc.in.Blocks()}); diff != "" {
				t.Errorf("Outcome(%d) mismatch (-want +got):\n%s", int(tc.in), diff)
			}
		})
	}
}
