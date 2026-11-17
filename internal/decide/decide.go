// Package decide turns findings into the outcome of a review: pass, advise
// or fail. It is pure so that the exit-code contract can be tested without
// a repository.
package decide

import "github.com/MarselOtska/cerberus/internal/review"

// Outcome is the verdict of a review. The zero value is not an outcome, so
// a caller that forgets to set it blocks instead of passing.
type Outcome int

// The outcomes, in increasing order of severity.
const (
	// Pass means there were no findings.
	Pass Outcome = iota + 1
	// Advise means there were findings, none at or above the threshold.
	Advise
	// Fail means at least one finding blocks the change.
	Fail
)

// String returns the lowercase name printed in the verdict line and the
// trace.
func (o Outcome) String() string {
	switch o {
	case Pass:
		return "pass"
	case Advise:
		return "advise"
	case Fail:
		return "fail"
	default:
		return "unknown"
	}
}

// Blocks reports whether the outcome must stop the change. Anything that is
// not a known non-blocking outcome blocks, so a corrupt value fails closed.
func (o Outcome) Blocks() bool {
	return o != Pass && o != Advise
}

// Decide returns Pass when there are no findings, Fail when any finding is
// at or above failOn, and Advise otherwise. failOn zero is advise mode and
// never fails. A finding whose severity is not one of the defined levels is
// treated as failing: a rule that forgot to set a severity must not slip
// under the threshold. A failOn outside the defined levels also fails,
// because the caller asked for a threshold Decide cannot honour.
func Decide(findings []review.Finding, failOn review.Severity) Outcome {
	if len(findings) == 0 {
		return Pass
	}

	if failOn == 0 {
		return Advise
	}

	if !known(failOn) {
		return Fail
	}

	for _, f := range findings {
		if !known(f.Severity) || f.Severity >= failOn {
			return Fail
		}
	}

	return Advise
}

func known(s review.Severity) bool {
	return s >= review.SeverityLow && s <= review.SeverityCritical
}
