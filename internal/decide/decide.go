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

// Decide returns Pass when there are no findings, Fail when any finding of a
// stable rule is at or above failOn, and Advise otherwise: a finding of an
// experimental rule only advises. failOn zero is advise mode and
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
		if Experimental(f.RuleID) {
			continue
		}

		if !known(f.Severity) || f.Severity >= failOn {
			return Fail
		}
	}

	return Advise
}

// Experimental reports whether a rule is in its experimental stage (D12,
// ADR 0011). A new rule ships experimental for one minor release: its
// findings are shown, marked as experimental, and advise, but never fail a
// change, whatever their severity. Moving a rule to stable is deleting its ID
// here. The match is exact, so a model finding that names one of these IDs
// is not taken for the rule's own.
func Experimental(ruleID string) bool {
	switch ruleID {
	case "AGT-004", "AGT-005", "AGT-006", "AGT-007", "AGT-008", "WF-AI", "DEP-001":
		return true
	default:
		return false
	}
}

func known(s review.Severity) bool {
	return s >= review.SeverityLow && s <= review.SeverityCritical
}

// WithModel is Decide over the deterministic findings, raised to
// Advise when the model review kept any finding. A model finding never
// fails a change on its own (ADR 0005): the model can be talked into
// anything, so it may ask a human to look, never block. A corrupt failOn
// still fails through Decide.
func WithModel(det, model []review.Finding, failOn review.Severity) Outcome {
	out := Decide(det, failOn)
	if len(model) > 0 && out == Pass {
		return Advise
	}

	return out
}

// MaxRisk caps the risk score.
const MaxRisk = 100

// Risk is a score from 0 to MaxRisk for the summary and the check run: each
// finding weighs low 5, medium 15, high 35 or critical 60, twice that when
// doubled says its file is one an agent obeys or one that runs in CI, and
// the sum stops at MaxRisk. A severity outside the defined levels weighs as
// critical, so a corrupt finding cannot lower the score. The score is shown
// only; it never changes the outcome. doubled is a function so decide does
// not import classify.
func Risk(findings []review.Finding, doubled func(review.Finding) bool) int {
	sum := 0

	for _, f := range findings {
		w := weight(f.Severity)
		if doubled != nil && doubled(f) {
			w *= 2
		}

		sum += w
		if sum >= MaxRisk {
			return MaxRisk
		}
	}

	return sum
}

func weight(s review.Severity) int {
	switch s {
	case review.SeverityLow:
		return 5
	case review.SeverityMedium:
		return 15
	case review.SeverityHigh:
		return 35
	case review.SeverityCritical:
		return 60
	default:
		return 60
	}
}
