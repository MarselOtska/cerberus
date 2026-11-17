package review_test

import (
	"fmt"
	"testing"

	"github.com/MarselOtska/cerberus/internal/review"
)

func TestSeverityString(t *testing.T) {
	t.Parallel()

	tests := []struct {
		s    review.Severity
		want string
	}{
		{review.SeverityLow, "low"},
		{review.SeverityMedium, "medium"},
		{review.SeverityHigh, "high"},
		{review.SeverityCritical, "critical"},
		{0, "unknown"},
		{review.SeverityCritical + 1, "unknown"},
	}

	for _, tt := range tests {
		if got := tt.s.String(); got != tt.want {
			t.Errorf("Severity(%d).String() = %q, want %q", int(tt.s), got, tt.want)
		}
	}
}

func TestSeverityOrder(t *testing.T) {
	t.Parallel()

	order := []review.Severity{review.SeverityLow, review.SeverityMedium, review.SeverityHigh, review.SeverityCritical}
	for i := 1; i < len(order); i++ {
		if order[i-1] >= order[i] {
			t.Errorf("%v is not below %v", order[i-1], order[i])
		}
	}
}

// A Finding printed whole, as a log line or error might, must not carry the
// PR text in Path or Evidence.
func TestFindingPrintDoesNotLeak(t *testing.T) {
	t.Parallel()

	f := review.Finding{
		RuleID:   "AGT-001",
		Severity: review.SeverityHigh,
		Path:     review.NewUntrusted(payload),
		Line:     3,
		Message:  "fixed text",
		Evidence: review.NewUntrusted(payload),
	}

	for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
		assertNoLeak(t, verb, fmt.Sprintf(verb, f))
	}
}
