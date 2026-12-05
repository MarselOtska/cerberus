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

func TestWithModel(t *testing.T) {
	t.Parallel()

	high := review.SeverityHigh

	cases := []struct {
		name   string
		det    []review.Finding
		model  []review.Finding
		failOn review.Severity
		want   decide.Outcome
	}{
		{"nothing", nil, nil, high, decide.Pass},
		{"model alone advises", nil, findings(review.SeverityCritical), high, decide.Advise},
		{"model alone in advise mode", nil, findings(review.SeverityCritical), 0, decide.Advise},
		{"model with an unknown severity still advises", nil, findings(review.Severity(99)), high, decide.Advise},
		{"deterministic below the threshold", findings(review.SeverityLow), findings(review.SeverityCritical), high, decide.Advise},
		{"deterministic fails", findings(high), nil, high, decide.Fail},
		{"deterministic fails with model", findings(high), findings(review.SeverityLow), high, decide.Fail},
		{"empty model is no model", nil, []review.Finding{}, high, decide.Pass},
		{"corrupt failOn fails with deterministic", findings(review.SeverityLow), nil, review.Severity(9), decide.Fail},
		{"corrupt failOn with model only advises", nil, findings(review.SeverityLow), review.Severity(9), decide.Advise},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if diff := cmp.Diff(tc.want, decide.WithModel(tc.det, tc.model, tc.failOn)); diff != "" {
				t.Errorf("WithModel (-want +got):\n%s", diff)
			}
		})
	}
}

func TestRisk(t *testing.T) {
	t.Parallel()

	agents := func(f review.Finding) bool { return f.RuleID == "agents" }
	tagged := func(rule string, s review.Severity) review.Finding {
		return review.Finding{RuleID: rule, Severity: s}
	}

	cases := []struct {
		name     string
		findings []review.Finding
		doubled  func(review.Finding) bool
		want     int
	}{
		{"empty", nil, agents, 0},
		{"low", findings(review.SeverityLow), agents, 5},
		{"medium", findings(review.SeverityMedium), agents, 15},
		{"high", findings(review.SeverityHigh), agents, 35},
		{"critical", findings(review.SeverityCritical), agents, 60},
		{"unknown weighs as critical", findings(review.Severity(0)), agents, 60},
		{"sum", findings(review.SeverityLow, review.SeverityMedium, review.SeverityHigh), agents, 55},
		{"doubled", []review.Finding{tagged("agents", review.SeverityMedium), tagged("T", review.SeverityLow)}, agents, 35},
		{"doubled low", []review.Finding{tagged("agents", review.SeverityLow)}, agents, 10},
		{"nil classifier doubles nothing", []review.Finding{tagged("agents", review.SeverityMedium)}, nil, 15},
		{"cap at 100", findings(review.SeverityCritical, review.SeverityCritical), agents, 100},
		{"exactly 100", findings(review.SeverityHigh, review.SeverityHigh, review.SeverityMedium, review.SeverityLow, review.SeverityLow, review.SeverityLow), agents, 100},
		{"just under 100", findings(review.SeverityHigh, review.SeverityHigh, review.SeverityMedium, review.SeverityLow, review.SeverityLow), agents, 95},
		{"doubled critical caps", []review.Finding{tagged("agents", review.SeverityCritical)}, agents, 100},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if diff := cmp.Diff(tc.want, decide.Risk(tc.findings, tc.doubled)); diff != "" {
				t.Errorf("Risk (-want +got):\n%s", diff)
			}
		})
	}
}

// D12: a rule ships experimental and only advises for one minor release.
func TestExperimental(t *testing.T) {
	t.Parallel()

	cases := []struct {
		rule string
		want bool
	}{
		{"AGT-001", false},
		{"AGT-002", false},
		{"AGT-003", false},
		{"AGT-004", true},
		{"AGT-005", true},
		{"AGT-006", true},
		{"AGT-007", true},
		{"AGT-008", true},
		{"WF-AI", true},
		{"wf-ai", false},
		{"DEP-001", true},
		{"DEP-002", false},
		{"agt-004", false},
		{"AGT-0040", false},
		{"", false},
		{"model/AGT-004", false},
	}

	for _, tc := range cases {
		t.Run(tc.rule, func(t *testing.T) {
			t.Parallel()

			if got := decide.Experimental(tc.rule); got != tc.want {
				t.Errorf("Experimental(%q) = %v, want %v", tc.rule, got, tc.want)
			}
		})
	}
}

// An experimental rule's finding advises at any severity, in every entry
// point, while a stable one next to it still fails.
func TestDecideExperimental(t *testing.T) {
	t.Parallel()

	high := review.SeverityHigh
	rule := func(id string, s review.Severity) review.Finding { return review.Finding{RuleID: id, Severity: s} }

	cases := []struct {
		name   string
		det    []review.Finding
		failOn review.Severity
		want   decide.Outcome
	}{
		{"experimental high advises", []review.Finding{rule("AGT-005", high)}, high, decide.Advise},
		{"experimental critical advises", []review.Finding{rule("AGT-006", review.SeverityCritical)}, review.SeverityLow, decide.Advise},
		{"experimental unknown severity advises", []review.Finding{rule("AGT-004", 0)}, high, decide.Advise},
		{"experimental in advise mode", []review.Finding{rule("AGT-004", high)}, 0, decide.Advise},
		{"stable next to experimental fails", []review.Finding{rule("AGT-004", high), rule("AGT-001", high)}, high, decide.Fail},
		{"stable below threshold", []review.Finding{rule("AGT-004", high), rule("AGT-001", review.SeverityLow)}, high, decide.Advise},
		{"corrupt failOn still fails", []review.Finding{rule("AGT-004", high)}, 9, decide.Fail},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if diff := cmp.Diff(tc.want, decide.Decide(tc.det, tc.failOn)); diff != "" {
				t.Errorf("Decide (-want +got):\n%s", diff)
			}

			if diff := cmp.Diff(tc.want, decide.WithModel(tc.det, nil, tc.failOn)); diff != "" {
				t.Errorf("WithModel (-want +got):\n%s", diff)
			}

			if diff := cmp.Diff(tc.want, decide.WithOverrides(tc.det, nil, nil, tc.failOn)); diff != "" {
				t.Errorf("WithOverrides (-want +got):\n%s", diff)
			}
		})
	}
}
