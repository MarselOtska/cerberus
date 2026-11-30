package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"

	forge "github.com/MarselOtska/cerberus/internal/forge/github"
	prreport "github.com/MarselOtska/cerberus/internal/report"
)

// The errors that stop Report before it writes anything when posting.
var (
	// ErrHeadMismatch means the trace is for another commit than the one
	// the run was started for.
	ErrHeadMismatch = errors.New("trace head does not match --head-sha")
	// ErrPullMismatch means the pull request is not the one the run was
	// started for: another head commit, base repository or head repository.
	ErrPullMismatch = errors.New("pull request does not match the run")
)

// Poster is the part of the GitHub client Report posts with. *forge.Client
// implements it; tests use a fake.
type Poster interface {
	Repo() string
	PullRequest(ctx context.Context, n int) (forge.Pull, error)
	IssueComments(ctx context.Context, n int) ([]forge.Comment, error)
	ReviewThreads(ctx context.Context, n int) ([]forge.Thread, error)
	CreateIssueComment(ctx context.Context, n int, body string) (int64, error)
	UpdateIssueComment(ctx context.Context, id int64, body string) error
	DeleteIssueComment(ctx context.Context, id int64) error
	CreateReviewComment(ctx context.Context, n int, commit, path string, line int, body string) error
	ResolveThread(ctx context.Context, id string) error
	Reviews(ctx context.Context, n int) ([]forge.Review, error)
	CreateCheckRun(ctx context.Context, run forge.CheckRun) error
}

// PostOptions says where and as whom Report posts.
type PostOptions struct {
	Poster Poster
	// PR is the pull request number.
	PR int
	// HeadSHA is the head commit the run was started for. The trace and the
	// pull request must both name it.
	HeadSHA string
	// HeadRepo, when not empty, is the owner/name the pull request's head
	// must come from, so a number from a fork's artifact cannot point the
	// poster at another pull request.
	HeadRepo string
	// Bot is the login the token posts as. Only its comments are updated,
	// deleted or resolved.
	Bot string
	// CheckName names the check run.
	CheckName string
	// Log takes the resolve failures, which do not stop the run.
	Log *slog.Logger
}

// pullState is what checkPull learned about the pull request.
type pullState struct {
	// open is false for a closed or merged pull request, which gets nothing
	// posted.
	open bool
	// fork is true when the head repository is not the base repository.
	fork bool
	// author is the login that opened the pull request, "" if unknown.
	author string
}

// checkPull binds the trace to the pull request before anything is written
// (T4): the trace's head, the run's head and the pull request's head must be
// one commit, the pull request must be on this repository and, when HeadRepo
// is set, from that head repository, and the trace must say it came from a
// fork exactly when the pull request does. The base commit is not compared:
// the base branch can move between the scan and the poster.
func checkPull(ctx context.Context, opt *PostOptions, t verified) (pullState, error) {
	if t.head != opt.HeadSHA {
		return pullState{}, fmt.Errorf("report: %w", ErrHeadMismatch)
	}

	pull, err := opt.Poster.PullRequest(ctx, opt.PR)
	if err != nil {
		return pullState{}, fmt.Errorf("report: %w", err)
	}

	// A deleted fork leaves the head repository empty; it differs from the
	// base, so the pull request still counts as a fork's.
	fork := !strings.EqualFold(pull.HeadRepo, pull.BaseRepo)

	switch {
	case pull.HeadSHA != opt.HeadSHA:
		return pullState{}, fmt.Errorf("report: %w: head commit", ErrPullMismatch)
	case !strings.EqualFold(pull.BaseRepo, opt.Poster.Repo()):
		return pullState{}, fmt.Errorf("report: %w: base repository", ErrPullMismatch)
	case opt.HeadRepo != "" && pull.HeadRepo == "":
		// A deleted fork cannot be shown to be the expected one.
		return pullState{}, fmt.Errorf("report: %w: head repository is gone", ErrPullMismatch)
	case opt.HeadRepo != "" && !strings.EqualFold(pull.HeadRepo, opt.HeadRepo):
		return pullState{}, fmt.Errorf("report: %w: head repository", ErrPullMismatch)
	case t.fork != fork:
		// A fork's trace that says it is not one would skip the rules a
		// fork gets, and the neutral downgrade would still apply here, so
		// this only catches a mistake or a crude forgery; see T4.
		return pullState{}, fmt.Errorf("report: %w: fork flag", ErrPullMismatch)
	}

	return pullState{open: pull.State == "open", fork: fork, author: pull.Author}, nil
}

// postCounts is what one run changed on the pull request.
type postCounts struct {
	created, updated, deleted, inline, notInDiff, resolved, resolveFailed int
}

// post makes the pull request show v: the sticky summary, the inline
// comments and the check run, last, so a run that fails halfway leaves no
// check run claiming a result the comments do not show.
func post(ctx context.Context, opt *PostOptions, v verified, fork bool, summary string, stdout io.Writer) error {
	plan, err := planPost(ctx, opt, v, summary)
	if err != nil {
		return err
	}

	var n postCounts

	if err := applySummary(ctx, opt, plan, &n); err != nil {
		return err
	}

	for _, c := range plan.CreateInline {
		err := opt.Poster.CreateReviewComment(ctx, opt.PR, opt.HeadSHA, c.Path, c.Line, c.Body)

		switch {
		case errors.Is(err, forge.ErrNotInDiff):
			// The summary lists the finding; GitHub only refuses the line.
			n.notInDiff++
		case err != nil:
			return fmt.Errorf("report: %w", err)
		default:
			n.inline++
		}
	}

	// Every 422 on a review comment reads as not in the diff. When all of a
	// run's inline comments are refused, something other than an outdated
	// line is more likely, so say so with counts only.
	if len(plan.CreateInline) > 0 && n.notInDiff == len(plan.CreateInline) {
		opt.Log.WarnContext(ctx, "every inline comment was refused as not in the diff", "refused", n.notInDiff)
	}

	for _, id := range plan.ResolveThreads {
		if err := opt.Poster.ResolveThread(ctx, id); err != nil {
			// A thread left open is cosmetic; the summary and the check run
			// are right. The error names the call and the status only.
			n.resolveFailed++

			opt.Log.WarnContext(ctx, "resolving a review thread failed", "err", err)

			continue
		}

		n.resolved++
	}

	if err := opt.Poster.CreateCheckRun(ctx, checkRun(opt, v, fork)); err != nil {
		return fmt.Errorf("report: %w", err)
	}

	_, err = fmt.Fprintf(stdout,
		"posted to pull request %d: summary %d created, %d updated, %d deleted; inline %d created, %d not in diff; threads %d resolved, %d failed; check run created\n",
		opt.PR, n.created, n.updated, n.deleted, n.inline, n.notInDiff, n.resolved, n.resolveFailed)
	if err != nil {
		return fmt.Errorf("report: %w", err)
	}

	return nil
}

// planPost reads what is on the pull request and plans the changes.
func planPost(ctx context.Context, opt *PostOptions, v verified, summary string) (prreport.Plan, error) {
	comments, err := opt.Poster.IssueComments(ctx, opt.PR)
	if err != nil {
		return prreport.Plan{}, fmt.Errorf("report: %w", err)
	}

	threads, err := opt.Poster.ReviewThreads(ctx, opt.PR)
	if err != nil {
		return prreport.Plan{}, fmt.Errorf("report: %w", err)
	}

	summaries := make([]prreport.Posted, 0, len(comments))
	for _, c := range comments {
		summaries = append(summaries, prreport.Posted{ID: c.ID, ThreadID: "", Author: c.Author, Body: c.Body, Resolved: false})
	}

	inline := make([]prreport.Posted, 0, len(threads))
	for _, t := range threads {
		inline = append(inline, prreport.Posted{ID: t.CommentID, ThreadID: t.ID, Author: t.Author, Body: t.Body, Resolved: t.Resolved})
	}

	plan := prreport.PlanComments(summaries, inline, opt.Bot, summary, prreport.InlineComments(v.findings, reportSuppressed(v.suppressed)))

	// The model findings of the run before are not in a run whose model
	// review is missing, so their threads look gone. Resolving them would
	// hide them for good, since a resolved thread counts as posted; every
	// thread stays open until a run with the model decides.
	if v.modelMissing {
		plan.ResolveThreads = nil
	}

	return plan, nil
}

func applySummary(ctx context.Context, opt *PostOptions, plan prreport.Plan, n *postCounts) error {
	if plan.UpdateSummary != 0 {
		if err := opt.Poster.UpdateIssueComment(ctx, plan.UpdateSummary, plan.SummaryBody); err != nil {
			return fmt.Errorf("report: %w", err)
		}

		n.updated++
	} else {
		if _, err := opt.Poster.CreateIssueComment(ctx, opt.PR, plan.SummaryBody); err != nil {
			return fmt.Errorf("report: %w", err)
		}

		n.created++
	}

	for _, id := range plan.DeleteSummaries {
		if err := opt.Poster.DeleteIssueComment(ctx, id); err != nil {
			return fmt.Errorf("report: %w", err)
		}

		n.deleted++
	}

	return nil
}

// checkRun is report's check run on the run's head commit, with a fork's
// pass downgraded to neutral. Both packages cap annotations at GitHub's 50; a
// test holds them equal.
func checkRun(opt *PostOptions, v verified, fork bool) forge.CheckRun {
	run := prreport.NewCheckRun(v.findings, v.outcome, countNotes(v)...)
	if fork {
		run = prreport.ForkCheckRun(v.findings, v.outcome, countNotes(v)...)
	}

	notes := make([]forge.Annotation, 0, len(run.Annotations))
	for _, a := range run.Annotations {
		notes = append(notes, forge.Annotation(a))
	}

	return forge.CheckRun{
		Name: opt.CheckName, HeadSHA: opt.HeadSHA, Conclusion: run.Conclusion,
		Title: run.Title, Summary: run.Summary, Annotations: notes,
	}
}
