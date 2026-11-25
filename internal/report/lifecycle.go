package report

import (
	"cmp"
	"slices"

	"github.com/MarselOtska/cerberus/internal/review"
)

// Posted is a comment already on the pull request, as the GitHub client read
// it. Body is Untrusted: anyone can comment, and only its opening marker is
// ever read.
type Posted struct {
	ID int64
	// ThreadID is the GraphQL node ID of a review comment's thread, used to
	// resolve it. Empty for an issue comment.
	ThreadID string
	// Author is the login that wrote the comment.
	Author   string
	Body     review.Untrusted
	Resolved bool
}

// Plan is what to change so the pull request shows the current findings
// (decision D7): one sticky summary, updated in place, and one inline comment
// per finding, with the threads of findings that went away resolved.
type Plan struct {
	// UpdateSummary is the ID of the summary to edit, or 0 to create one.
	UpdateSummary int64
	SummaryBody   string
	// DeleteSummaries are extra summaries from earlier runs that raced.
	DeleteSummaries []int64
	// CreateInline are the findings with no comment yet.
	CreateInline []InlineComment
	// ResolveThreads are the open threads of findings no longer reported.
	ResolveThreads []string
}

// PlanComments compares what Cerberus posted before with what it would post
// now. want is every inline comment the current findings call for. Only
// comments by bot (a login that is not empty) that open with a Cerberus
// marker count, so a marker that someone else wrote, or that appears later in
// a body, changes nothing. At most MaxInlineComments are created per run; the
// rest follow on the next push, and the summary lists them all meanwhile.
//
// An inline comment whose finding is still reported stays as it is, even if a
// person resolved its thread: resolving is how a reviewer dismisses it, and
// the summary and check run still list the finding. GitHub keeps the comment
// on the line it was posted on, or marks it outdated when that line changed.
func PlanComments(summaries, inline []Posted, bot, summaryBody string, want []InlineComment) Plan {
	plan := Plan{SummaryBody: summaryBody}
	plan.UpdateSummary, plan.DeleteSummaries = planSummary(summaries, bot)
	plan.CreateInline, plan.ResolveThreads = planInline(inline, bot, want)

	return plan
}

// planSummary picks the summary to update, the oldest of bot's, and the
// others to delete.
func planSummary(summaries []Posted, bot string) (update int64, del []int64) {
	var own []Posted

	for _, c := range summaries {
		if bot != "" && c.Author == bot {
			if k, _ := parseMarker(c.Body); k == markerSummary {
				own = append(own, c)
			}
		}
	}

	// The oldest summary stays, so its place in the conversation holds.
	slices.SortFunc(own, func(a, b Posted) int { return cmp.Compare(a.ID, b.ID) })

	if len(own) == 0 {
		return 0, nil
	}

	for _, c := range own[1:] {
		del = append(del, c.ID)
	}

	return own[0].ID, del
}

// planInline is the inline comments to create, at most MaxInlineComments, and
// the open threads of bot's whose finding is no longer wanted.
func planInline(inline []Posted, bot string, want []InlineComment) (create []InlineComment, resolve []string) {
	wanted := make(map[string]bool, len(want))
	for _, w := range want {
		wanted[w.Fingerprint] = true
	}

	posted := make(map[string]bool, len(inline))

	for _, c := range inline {
		if bot == "" || c.Author != bot {
			continue
		}

		k, fp := parseMarker(c.Body)
		if k != markerFinding {
			continue
		}

		// A resolved thread counts as posted, so a finding the author
		// resolved is not posted again on every push. A finding that comes
		// back after Cerberus resolved its thread stays in the summary and
		// the check run (ADR 0007).
		posted[fp] = true

		if !wanted[fp] && !c.Resolved && c.ThreadID != "" && !slices.Contains(resolve, c.ThreadID) {
			resolve = append(resolve, c.ThreadID)
		}
	}

	for _, w := range want {
		if len(create) == MaxInlineComments {
			break
		}

		if !posted[w.Fingerprint] {
			create = append(create, w)
		}
	}

	return create, resolve
}
