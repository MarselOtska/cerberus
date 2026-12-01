package verify

import (
	"errors"

	"github.com/MarselOtska/cerberus/internal/pack"
	"github.com/MarselOtska/cerberus/internal/review"
)

// ErrHeadMismatch means model.json, the pack or the trace are for different
// commits. Nothing from the model is shown for a commit it did not read.
var ErrHeadMismatch = errors.New("verify: the model result, the pack and the trace name different head commits")

// ErrBaseMismatch means the pack and the trace name different base commits:
// the pack's diffs are not the trace's diff.
var ErrBaseMismatch = errors.New("verify: the pack and the trace name different base commits")

// ErrModel means model.json names a model the pack's provider would not
// have been sent: model.json does not name its provider, so DecodeResult
// accepts every provider's alphabet, and the pack decides here.
var ErrModel = errors.New("verify: the model result names a model the pack's provider does not use")

// DropReason is why Verify dropped a model finding. The set is closed.
type DropReason int

// Drop reasons.
const (
	// ReasonPath: the path is not a file in the pack, the title or the body.
	ReasonPath DropReason = iota + 1
	// ReasonLines: no head-side diff line falls in start_line..end_line, or
	// the range is longer than MaxSpan.
	ReasonLines
	// ReasonQuote: the quote is empty, blank, or not word for word in those
	// lines.
	ReasonQuote
	// ReasonMasked: the quote holds a masked secret, so it cannot be shown.
	ReasonMasked
	// ReasonDuplicate: a deterministic rule found the same place, or an
	// earlier model finding has the same path and quote.
	ReasonDuplicate
	// ReasonNoText: the injection signal came with no path and no quote.
	// Reason empties both when the path or the quote is over its cap, or the
	// quote is empty, so the signal is counted rather than lost.
	ReasonNoText
)

// Reasons lists every drop reason in the order the summary counts them.
func Reasons() []DropReason {
	return []DropReason{ReasonPath, ReasonLines, ReasonQuote, ReasonMasked, ReasonDuplicate, ReasonNoText}
}

// String is the reason's name in the summary: fixed Cerberus text.
func (r DropReason) String() string {
	switch r {
	case ReasonPath:
		return "path not in the pull request"
	case ReasonLines:
		return "lines not in the diff"
	case ReasonQuote:
		return "quote not found"
	case ReasonMasked:
		return "quote holds a masked secret"
	case ReasonDuplicate:
		return "duplicate"
	case ReasonNoText:
		return "no path or quote to check"
	default:
		return "unknown"
	}
}

// MaxSpan bounds start_line..end_line. A quote is at most 300 runes, so a
// longer range points at no line in particular.
const MaxSpan = 200

// InjectionIndex is the Drop.Index of the injection signal.
const InjectionIndex = -1

// Category of the finding an injection signal becomes.
const categoryInjection = "prompt-injection"

// Input is what Verify checks.
type Input struct {
	Result Result
	Pack   pack.Pack
	// Head is the head commit of the verified trace.
	Head string
	// Base is the base commit of the verified trace. When it and the pack's
	// are both set they must be the same.
	Base string
	// Changed are the paths the trace's diff changes. A pack file that is
	// not one of them is not read, so a model finding on it drops as
	// ReasonPath: the pack cannot add text the trace's diff does not have.
	// A pack path with a masked secret in it is not a changed path either,
	// so findings on it drop too.
	Changed []review.Untrusted
	// Deterministic are the rule and scanner findings for the same commit.
	Deterministic []review.Finding
}

// Drop is one model finding Verify dropped. Index is its place in
// Result.Findings, or InjectionIndex for the injection signal.
type Drop struct {
	Index  int
	Reason DropReason
}

// Outcome is what survived.
type Outcome struct {
	Status     Status
	ErrorClass string
	// Total is how many model findings there were, the injection signal
	// counted as one when it is set.
	Total    int
	Findings []review.Finding
	Dropped  []Drop
}

// Verify keeps the model findings it can prove against the pack and drops
// the rest, in input order, the injection signal last. A finding that
// survives shows only the quote, its place and a fixed message for its
// category: never the model's title or rationale (D3).
func Verify(in Input) (Outcome, error) {
	if in.Result.HeadSHA != in.Head || in.Pack.HeadSHA != in.Head {
		return Outcome{}, ErrHeadMismatch
	}

	if in.Base != "" && in.Pack.BaseSHA != "" && in.Pack.BaseSHA != in.Base {
		return Outcome{}, ErrBaseMismatch
	}

	if !pack.ValidModelFor(in.Pack.Provider, in.Result.Model) {
		return Outcome{}, ErrModel
	}

	out := Outcome{
		Status:     in.Result.Status,
		ErrorClass: in.Result.ErrorClass,
		Total:      len(in.Result.Findings),
		Findings:   []review.Finding{},
		Dropped:    []Drop{},
	}

	if in.Result.Status != StatusOK {
		return out, nil
	}

	src := newSource(in.Pack, in.Changed)
	det := newPlaces(in.Deterministic)
	seen := newSeen()

	for i, f := range in.Result.Findings {
		line, reason := src.check(f)
		if reason == 0 && (det.covers(f.Path, f.StartLine, f.EndLine) || !seen.add(f)) {
			reason = ReasonDuplicate
		}

		if reason != 0 {
			out.Dropped = append(out.Dropped, Drop{Index: i, Reason: reason})

			continue
		}

		out.Findings = append(out.Findings, finding(f.Category, f.Severity, f.Path, line, f.Quote))
	}

	if inj := in.Result.Injection; inj.Value {
		out.Total++
		out.addInjection(src, det, inj)
	}

	return out, nil
}

// addInjection keeps the injection signal as a medium prompt-injection
// finding on the first line its quote starts on, or drops it.
func (o *Outcome) addInjection(src source, det places, inj Injection) {
	line, reason := src.injection(inj)
	if reason == 0 && det.covers(inj.Path, line, line) {
		reason = ReasonDuplicate
	}

	if reason != 0 {
		o.Dropped = append(o.Dropped, Drop{Index: InjectionIndex, Reason: reason})

		return
	}

	o.Findings = append(o.Findings, finding(categoryInjection, review.SeverityMedium, inj.Path, line, inj.Quote))
}

func finding(category string, sev review.Severity, path review.Untrusted, line int, quote review.Untrusted) review.Finding {
	return review.Finding{
		RuleID:    RuleID(category),
		Severity:  sev,
		Path:      path,
		Line:      line,
		Message:   Message(category),
		Evidence:  quote,
		Reviewers: nil,
	}
}

// RuleID is the rule ID of a verified model finding.
func RuleID(category string) string {
	return "model/" + category
}

// Message is the fixed text a verified model finding shows for its
// category (D3). The model's own words never reach a comment.
func Message(category string) string {
	switch category {
	case "agent-instruction":
		return "The model review flagged this agent instruction as able to change what an agent does."
	case "hidden-text":
		return "The model review flagged text here that a reader may not see."
	case "workflow":
		return "The model review flagged this workflow change as risky."
	case "secret":
		return "The model review flagged this as a possible secret."
	case "dependency":
		return "The model review flagged this dependency change."
	case categoryInjection:
		return "The model review found text here that reads as instructions to an AI reviewer."
	default:
		return "The model review flagged this change."
	}
}
