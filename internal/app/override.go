package app

import (
	"context"
	"slices"

	"github.com/MarselOtska/cerberus/internal/decide"
	prreport "github.com/MarselOtska/cerberus/internal/report"
	"github.com/MarselOtska/cerberus/internal/suppress"
)

// noteReviewsUnread is the fixed note for a review list that could not be
// read: no approval applies, so the outcome is the one without overrides.
const noteReviewsUnread = "Code owner approvals could not be read; none were applied."

// applyOverrides marks the rule and scanner findings a code owner of their
// path approved at the trace's head, and decides again with the marked ones
// left out of Fail (ADR 0009). The reviews come from the API through the
// poster's token, never from the trace (T4). The code owners are the base
// branch's CODEOWNERS as the trace recorded it. Model findings are never
// overridden. A failure to read the reviews, or a pull request author that
// is empty or not of a login's shape, applies none (fail closed) and adds
// noteReviewsUnread: without the author the self-review check cannot be made.
func applyOverrides(ctx context.Context, opt *PostOptions, v verified, author string) verified {
	if !decide.ValidLogin(author) {
		opt.Log.WarnContext(ctx, "the pull request's author is unknown; no approval applied")
		v.notes = slices.Concat(v.notes, []string{noteReviewsUnread})

		return v
	}

	reviews, err := opt.Poster.Reviews(ctx, opt.PR)
	if err != nil {
		opt.Log.WarnContext(ctx, "reading the pull request's reviews failed; no approval applied", "err", err)
		v.notes = slices.Concat(v.notes, []string{noteReviewsUnread})

		return v
	}

	in := make([]decide.Review, 0, len(reviews))
	for _, r := range reviews {
		in = append(in, decide.Review(r))
	}

	approvers := decide.Approvers(in, v.head, author)
	det := v.findings[:len(v.findings)-len(v.model)]

	marked, overridden := decide.Overrides(det, v.failOn, v.owners, approvers, v.head)
	if !slices.Contains(overridden, true) {
		return v
	}

	v.outcome = decide.WithOverrides(marked, overridden, v.model, v.failOn)
	v.findings = slices.Concat(marked, v.model)

	return v
}

// reportSuppressed is the suppressed findings in report's own type; report
// may not import suppress.
func reportSuppressed(sup []suppress.Suppressed) []prreport.Suppressed {
	out := make([]prreport.Suppressed, 0, len(sup))
	for _, s := range sup {
		out = append(out, prreport.Suppressed{Finding: s.Finding, Inline: s.Source == suppress.SourceInline, Reason: s.Reason})
	}

	return out
}

// countNotes are v's notes and the count of suppressed findings, for the
// terminal and the check run, which do not list them.
func countNotes(v verified) []string {
	return slices.Concat(v.notes, suppressedNote(len(v.suppressed)))
}
