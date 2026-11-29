package report

import (
	"slices"
	"strings"

	"github.com/MarselOtska/cerberus/internal/decide"
	"github.com/MarselOtska/cerberus/internal/render"
	"github.com/MarselOtska/cerberus/internal/review"
)

const (
	// MaxAnnotations is the most annotations GitHub takes in one check run
	// request.
	MaxAnnotations = 50
	// maxCheckSummaryBytes is GitHub's limit on output.summary, 65535
	// characters.
	maxCheckSummaryBytes = 65535
)

// CheckRun is the result of a Cerberus check run, in the shape of the GitHub
// API's output object.
type CheckRun struct {
	// Conclusion is success, neutral or failure.
	Conclusion  string
	Title       string
	Summary     string
	Annotations []Annotation
}

// Annotation marks one line of a file in the check run. GitHub shows its
// fields as plain text, but they are escaped anyway, because the same text is
// read in logs and by other tools.
type Annotation struct {
	Path      string
	StartLine int
	EndLine   int
	// Level is notice, warning or failure.
	Level   string
	Title   string
	Message string
}

// NewCheckRun is the check run for findings with the outcome decide gave.
// Pass is success, Advise is neutral and Fail, or any other value, is
// failure. Annotations cover the findings on a line of a file in the
// summary's order, at most MaxAnnotations, of which at most
// MaxModelInlineComments are the model's.
func NewCheckRun(findings []review.Finding, outcome decide.Outcome, notes ...string) CheckRun {
	return newCheckRun(findings, outcome, false, notes)
}

// ForkCheckRun is NewCheckRun for a pull request from a fork. The fork could
// edit the workflow that produced the trace, so a pass it reports is not
// proof that the scan ran: success becomes neutral, and the title and
// summary say why. Advise stays neutral and Fail stays failure; a forged
// failure only blocks the fork's own pull request.
func ForkCheckRun(findings []review.Finding, outcome decide.Outcome, notes ...string) CheckRun {
	return newCheckRun(findings, outcome, true, notes)
}

func newCheckRun(findings []review.Finding, outcome decide.Outcome, fork bool, notes []string) CheckRun {
	if fork {
		notes = slices.Concat([]string{forkNote}, notes)
	}

	run := CheckRun{
		Conclusion: conclusion(outcome),
		Title:      "Cerberus: " + outcomeWord(outcome) + ". " + counts(findings),
		Summary:    summary(findings, nil, outcome, maxCheckSummaryBytes, "", notes),
	}

	if fork && run.Conclusion == "success" {
		run.Conclusion = "neutral"
		run.Title = "Cerberus: " + outcomeWord(outcome) + " from a run whose workflow the fork could edit. " + counts(findings)
	}

	model := 0

	for _, f := range ordered(findings) {
		if len(run.Annotations) == MaxAnnotations {
			break
		}

		path, ok := apiPath(f)
		if !ok || f.Line < 1 || (isModel(f) && model == MaxModelInlineComments) {
			continue
		}

		if isModel(f) {
			model++
		}

		run.Annotations = append(run.Annotations, Annotation{
			Path:      path,
			StartLine: f.Line,
			EndLine:   f.Line,
			Level:     annotationLevel(f.Severity),
			Title:     render.Escape(f.RuleID, maxFieldRunes),
			Message:   annotationMessage(f),
		})
	}

	return run
}

func conclusion(o decide.Outcome) string {
	switch o {
	case decide.Pass:
		return "success"
	case decide.Advise:
		return "neutral"
	case decide.Fail:
		return "failure"
	default:
		// An outcome that is none of the three blocks, as decide.Blocks does.
		return "failure"
	}
}

func annotationLevel(s review.Severity) string {
	switch s {
	case review.SeverityLow:
		return "notice"
	case review.SeverityMedium:
		return "warning"
	case review.SeverityHigh, review.SeverityCritical:
		return "failure"
	default:
		// Unknown ranks as critical, as decide treats it.
		return "failure"
	}
}

// annotationMessage is the message and the evidence, each line escaped. An
// annotation is plain text, so the evidence needs no fence.
func annotationMessage(f review.Finding) string {
	msg := render.Escape(f.Message, maxMessageRunes)

	if lines, left := evidenceLines(f.Evidence, maxEvidenceLines, maxEvidenceRunes); lines != nil {
		msg += "\n\n" + strings.Join(lines, "\n") + "\n" + moreLines(left)
	}

	return strings.TrimSuffix(msg, "\n")
}
