package scanners

import (
	"slices"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/MarselOtska/cerberus/internal/review"
)

func found(rule, file string, line int, text string) occurrence {
	return occurrence{
		finding: review.Finding{
			RuleID:    rule,
			Severity:  review.SeverityHigh,
			Path:      review.NewUntrusted(file),
			Line:      line,
			Message:   "",
			Evidence:  review.NewUntrusted(text),
			Reviewers: nil,
		},
		file: file,
		text: text,
	}
}

// A dangerous trigger is keyed by name, so one old trigger covers only itself, and
// a finding with no usable name is reported even when base has the same one.
func TestSubtractDangerousTriggers(t *testing.T) {
	t.Parallel()

	const file = ".github/workflows/a.yml"

	unknown := found(ruleDangerousTriggers, file, 2, "")
	unknown.unmatched = true

	target := found(ruleDangerousTriggers, file, 2, "pull_request_target")
	run := found(ruleDangerousTriggers, file, 2, "workflow_run")

	tests := []struct {
		name string
		head []occurrence
		base []occurrence
		want []string
	}{
		{"the same trigger", []occurrence{target}, []occurrence{target}, []string{}},
		{"another trigger", []occurrence{run}, []occurrence{target}, []string{"workflow_run"}},
		{"a second trigger", []occurrence{target, run}, []occurrence{target}, []string{"workflow_run"}},
		{"an unknown trigger on both sides", []occurrence{unknown}, []occurrence{unknown}, []string{""}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			findings := subtract(slices.Clone(tc.head), tc.base, map[string][]string{file: {file}})

			got := make([]string, 0, len(findings))
			for i := range findings {
				got = append(got, findings[i].Evidence.Raw())
			}

			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("subtract() (-want +got):\n%s", diff)
			}
		})
	}
}

func TestSubtract(t *testing.T) {
	t.Parallel()

	const (
		ruleA = "zizmor/a"
		ruleB = "zizmor/b"
		fileA = ".github/workflows/a.yml"
		fileB = ".github/workflows/b.yml"
	)

	same := map[string][]string{fileA: {fileA}}

	type row struct {
		Rule string
		File string
		Line int
	}

	tests := []struct {
		name    string
		head    []occurrence
		base    []occurrence
		headsOf map[string][]string
		want    []row
	}{
		{
			name:    "new finding",
			head:    []occurrence{found(ruleA, fileA, 3, "x")},
			headsOf: same,
			want:    []row{{ruleA, fileA, 3}},
		},
		{
			name:    "old finding",
			head:    []occurrence{found(ruleA, fileA, 3, "x")},
			base:    []occurrence{found(ruleA, fileA, 3, "x")},
			headsOf: same,
			want:    []row{},
		},
		{
			name:    "old finding that moved",
			head:    []occurrence{found(ruleA, fileA, 30, "x")},
			base:    []occurrence{found(ruleA, fileA, 3, "x")},
			headsOf: same,
			want:    []row{},
		},
		{
			name:    "line text changed",
			head:    []occurrence{found(ruleA, fileA, 3, "y")},
			base:    []occurrence{found(ruleA, fileA, 3, "x")},
			headsOf: same,
			want:    []row{{ruleA, fileA, 3}},
		},
		{
			name:    "other rule on the same line",
			head:    []occurrence{found(ruleB, fileA, 3, "x")},
			base:    []occurrence{found(ruleA, fileA, 3, "x")},
			headsOf: same,
			want:    []row{{ruleB, fileA, 3}},
		},
		{
			name:    "a second copy is new",
			head:    []occurrence{found(ruleA, fileA, 9, "x"), found(ruleA, fileA, 3, "x")},
			base:    []occurrence{found(ruleA, fileA, 3, "x")},
			headsOf: same,
			want:    []row{{ruleA, fileA, 9}},
		},
		{
			name:    "renamed file",
			head:    []occurrence{found(ruleA, fileB, 3, "x")},
			base:    []occurrence{found(ruleA, fileA, 3, "x")},
			headsOf: map[string][]string{fileA: {fileB}},
			want:    []row{},
		},
		{
			name:    "same name without a rename is another file",
			head:    []occurrence{found(ruleA, fileB, 3, "x")},
			base:    []occurrence{found(ruleA, fileA, 3, "x")},
			headsOf: same,
			want:    []row{{ruleA, fileB, 3}},
		},
		{
			name:    "one base file became two",
			head:    []occurrence{found(ruleA, fileA, 3, "x"), found(ruleA, fileB, 3, "x")},
			base:    []occurrence{found(ruleA, fileA, 3, "x")},
			headsOf: map[string][]string{fileA: {fileA, fileB}},
			want:    []row{},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			findings := subtract(tc.head, tc.base, tc.headsOf)

			got := make([]row, 0, len(findings))
			for _, f := range findings {
				got = append(got, row{f.RuleID, f.Path.Raw(), f.Line})
			}

			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("subtract() (-want +got):\n%s", diff)
			}
		})
	}
}
