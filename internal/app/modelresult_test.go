//go:build linux || darwin

package app

import (
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/MarselOtska/cerberus/internal/decide"
	"github.com/MarselOtska/cerberus/internal/reason"
)

// TestModelReview: the counts CerberusBench reads are the ones Report shows,
// through the same path: Verify keeps what it can prove, and a model review
// that failed or was rejected leaves the verdict to the rules (D6).
func TestModelReview(t *testing.T) {
	t.Parallel()

	ok := newModelRun(t, readmeAnswer, "")
	failed := newModelRun(t, readmeAnswer, reason.ClassOverloaded)

	tests := []struct {
		name string
		run  modelRun
		want ModelResult
	}{
		{
			name: "verified",
			run:  ok,
			want: ModelResult{
				Deterministic: decide.Pass, Outcome: decide.Advise, Status: ModelOK, ErrorClass: "",
				Total: 2, Kept: []string{"model/dependency"}, Dropped: 1, Invalid: 0,
			},
		},
		{
			name: "unavailable",
			run:  failed,
			want: ModelResult{Deterministic: decide.Pass, Outcome: decide.Pass, Status: ModelUnavailable, ErrorClass: "overloaded", Kept: []string{}},
		},
		{
			name: "rejected",
			run:  modelRun{trace: ok.trace, pack: ok.pack, model: failed.pack},
			want: ModelResult{Deterministic: decide.Pass, Outcome: decide.Pass, Status: ModelRejected, Kept: []string{}},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := ModelReview(t.Context(), tc.run.trace, tc.run.pack, tc.run.model)
			if err != nil {
				t.Fatal(err)
			}

			if diff := cmp.Diff(tc.want, got, cmp.FilterPath(func(p cmp.Path) bool { return p.Last().String() == ".Usage" }, cmp.Ignore())); diff != "" {
				t.Errorf("ModelReview (-want +got):\n%s", diff)
			}
		})
	}

	if _, err := ModelReview(t.Context(), t.TempDir(), ok.pack, ok.model); err == nil {
		t.Error("a bad trace must be an error")
	}
}
