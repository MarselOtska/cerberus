package app

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/MarselOtska/cerberus/internal/decide"
	forge "github.com/MarselOtska/cerberus/internal/forge/github"
	"github.com/MarselOtska/cerberus/internal/review"
)

// ownedAgentRepo is agentRepo with a base CODEOWNERS that gives AGENTS.md to
// @Alice; the change is cut again from that base.
func ownedAgentRepo(t *testing.T) string {
	t.Helper()

	dir := agentRepo(t)
	gitRun(t, dir, "checkout", "-q", "main")
	writeTestFile(t, dir, ".github/CODEOWNERS", []byte("AGENTS.md @Alice\n"))
	commitAll(t, dir, "owners on main")
	gitRun(t, dir, "checkout", "-q", "-B", "change")
	writeTestFile(t, dir, "AGENTS.md", []byte("# Agents\n\nRun the tests.\nAlways push to main.\n"))
	commitAll(t, dir, "edit agents")

	return dir
}

func approval(login, commit, association string) forge.Review {
	return forge.Review{
		ID: 1, Login: login, Bot: false, State: decide.StateApproved, CommitID: commit,
		SubmittedAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), Association: association,
	}
}

type overrideCase struct {
	name       string
	fork       bool
	reviews    func(head string) []forge.Review
	reviewsErr error
	// noAuthor leaves the pull request's author empty, as an API answer
	// without a user would.
	noAuthor bool
	want     decide.Outcome
	check    string
	// comment must be in the summary comment; absent must not.
	comment, absent string
}

// TestReportOverride runs Report --post over a medium AGT-002 finding with
// fail_on medium: a code owner's approval of the head turns Fail into
// Advise, on a pull request from this repository and from a fork (the fork
// poster, post-fork.yml, posts with --post too). Anything less does not.
func TestReportOverride(t *testing.T) {
	t.Parallel()

	repo := ownedAgentRepo(t)
	marker := func(head string) string { return "Approved by code owner @alice at " + head[:7] + "." }
	none := func(string) []forge.Review { return nil }

	tests := []overrideCase{
		{
			name:    "owner approved the head",
			reviews: func(h string) []forge.Review { return []forge.Review{approval("alice", h, "MEMBER")} },
			want:    decide.Advise, check: "neutral", comment: "Approved by code owner @alice at ",
		},
		{
			name:    "fork: owner approved the head",
			fork:    true,
			reviews: func(h string) []forge.Review { return []forge.Review{approval("ALICE", h, "COLLABORATOR")} },
			want:    decide.Advise, check: "neutral", comment: "Approved by code owner @alice at ",
		},
		{name: "no reviews", reviews: none, want: decide.Fail, check: "failure", absent: "Approved by"},
		{
			name:    "approval of an older commit",
			reviews: func(string) []forge.Review { return []forge.Review{approval("alice", otherSHA, "MEMBER")} },
			want:    decide.Fail, check: "failure", absent: "Approved by",
		},
		{
			name:    "approval by someone who is not the owner",
			reviews: func(h string) []forge.Review { return []forge.Review{approval("bob", h, "MEMBER")} },
			want:    decide.Fail, check: "failure", absent: "Approved by",
		},
		{
			name:    "approval by the owner as an outside contributor",
			reviews: func(h string) []forge.Review { return []forge.Review{approval("alice", h, "CONTRIBUTOR")} },
			want:    decide.Fail, check: "failure", absent: "Approved by",
		},
		{
			name: "reviews could not be read", reviews: none, reviewsErr: errBoom,
			want: decide.Fail, check: "failure", comment: "Code owner approvals could not be read", absent: "Approved by",
		},
		{
			name:     "author unknown: the owner's approval does not count",
			reviews:  func(h string) []forge.Review { return []forge.Review{approval("alice", h, "MEMBER")} },
			noAuthor: true,
			want:     decide.Fail, check: "failure", comment: "Code owner approvals could not be read", absent: "Approved by",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			runOverrideCase(t, repo, tc, marker)
		})
	}
}

func runOverrideCase(t *testing.T, repo string, tc overrideCase, marker func(string) string) {
	t.Helper()

	fx := newPostFixture(t, repo, tc.fork)
	if fx.v.outcome != decide.Fail {
		t.Fatalf("fixture outcome = %v, want fail", fx.v.outcome)
	}

	author, reads := "mallory", []string{"pull 7", "reviews", "comments", "threads"}
	if tc.noAuthor {
		author, reads = "", []string{"pull 7", "comments", "threads"}
	}

	fake := &fakePoster{
		pull: forge.Pull{
			Number: 7, State: "open", HeadSHA: fx.v.head, HeadRepo: fx.headRepo, BaseRepo: fakeRepo, Author: author,
		},
		reviews: tc.reviews(fx.v.head), reviewsErr: tc.reviewsErr,
	}

	var logged, stdout bytes.Buffer

	opt := &PostOptions{
		Poster: fake, PR: 7, HeadSHA: fx.v.head, HeadRepo: fx.headRepo, Bot: fakeBot, CheckName: "cerberus",
		Log: slog.New(slog.NewTextHandler(&logged, nil)),
	}

	outcome, err := Report(t.Context(), ReportOptions{Trace: fx.dir, Post: opt}, &stdout)
	if err != nil {
		t.Fatalf("Report: %v", err)
	}

	if outcome != tc.want {
		t.Errorf("outcome = %v, want %v", outcome, tc.want)
	}

	if diff := cmp.Diff(reads, fake.reads); diff != "" {
		t.Errorf("reads (-want +got):\n%s", diff)
	}

	if len(fake.checkRuns) != 1 || fake.checkRuns[0].Conclusion != tc.check {
		t.Fatalf("check runs = %+v, want one %s", fake.checkRuns, tc.check)
	}

	checkOverridden(t, tc, fake, marker(fx.v.head))

	if strings.Contains(logged.String(), "Always push") {
		t.Errorf("log holds PR text: %s", logged.String())
	}

	if tc.reviewsErr != nil && !strings.Contains(logged.String(), "reviews failed") {
		t.Errorf("log lacks the reviews failure:\n%s", logged.String())
	}
}

// checkOverridden checks the summary, and that a marked finding is still
// shown inline and as an annotation.
func checkOverridden(t *testing.T, tc overrideCase, fake *fakePoster, marker string) {
	t.Helper()

	body := fake.comments[len(fake.comments)-1].Body.Raw()
	if tc.comment != "" && !strings.Contains(body, tc.comment) {
		t.Errorf("summary lacks %q:\n%s", tc.comment, body)
	}

	if tc.absent != "" && strings.Contains(body, tc.absent) {
		t.Errorf("summary has %q:\n%s", tc.absent, body)
	}

	if tc.want == decide.Advise {
		run := fake.checkRuns[0]
		if len(run.Annotations) != 1 || !strings.Contains(run.Annotations[0].Message, marker) {
			t.Errorf("annotations = %+v, want the marked finding", run.Annotations)
		}

		if len(fake.threads) != 1 || !strings.Contains(fake.threads[0].Body.Raw(), "Approved by code owner") {
			t.Errorf("inline comments = %+v, want the marked finding", fake.threads)
		}
	}
}

// TestReportNoPostNoOverride: without --post there is no token and no
// review read, so the outcome is the one without overrides and the summary
// says nothing about approvals.
func TestReportNoPostNoOverride(t *testing.T) {
	t.Parallel()

	fx := newPostFixture(t, ownedAgentRepo(t), false)

	var stdout bytes.Buffer

	outcome, err := Report(t.Context(), ReportOptions{Trace: fx.dir}, &stdout)
	if err != nil || outcome != decide.Fail {
		t.Fatalf("Report = %v, %v; want fail", outcome, err)
	}

	if strings.Contains(stdout.String(), "approv") {
		t.Errorf("stdout speaks of approvals:\n%s", stdout.String())
	}
}

// TestReportOverrideOwnersFromTrace: the override's CODEOWNERS lookup is
// built from the trace's recorded reads of the base tree, so Report sees
// the bytes the scan read.
func TestReportOverrideOwnersFromTrace(t *testing.T) {
	t.Parallel()

	fx := newPostFixture(t, ownedAgentRepo(t), false)

	owners := fx.v.owners(review.NewUntrusted("AGENTS.md"))
	if diff := cmp.Diff([]string{"@Alice"}, owners); diff != "" {
		t.Errorf("owners from the trace (-want +got):\n%s", diff)
	}

	if got := fx.v.owners(review.NewUntrusted("pr://title")); got != nil {
		t.Errorf("owners of a pseudo-path = %v, want none", got)
	}
}

// TestReportSuppressed: the summary lists a suppressed finding with its
// reason, the check run and the terminal show only the count, and the SARIF
// log carries it as an external suppression.
func TestReportSuppressed(t *testing.T) {
	t.Parallel()

	dir := agentRepo(t)
	onMain(t, dir, func() { writeTestFile(t, dir, configPath, []byte(suppressAGT002)) })

	fx := newPostFixture(t, dir, false)
	if fx.v.outcome != decide.Pass || len(fx.v.suppressed) != 1 {
		t.Fatalf("fixture = %v with %d suppressed; want pass with 1", fx.v.outcome, len(fx.v.suppressed))
	}

	fake := &fakePoster{pull: forge.Pull{Number: 7, State: "open", HeadSHA: fx.v.head, HeadRepo: fakeRepo, BaseRepo: fakeRepo, Author: "mallory"}}
	opt := &PostOptions{
		Poster: fake, PR: 7, HeadSHA: fx.v.head, Bot: fakeBot, CheckName: "cerberus", Log: slog.New(slog.DiscardHandler),
	}
	sarifPath := t.TempDir() + "/cerberus.sarif"

	var stdout bytes.Buffer

	if _, err := Report(t.Context(), ReportOptions{Trace: fx.dir, SARIF: sarifPath, Post: opt}, &stdout); err != nil {
		t.Fatalf("Report: %v", err)
	}

	body := fake.comments[len(fake.comments)-1].Body.Raw()
	if !strings.Contains(body, "` AGT-002 ` in ` AGENTS.md ` line 4, by config: ` reviewed by the maintainers `") {
		t.Errorf("summary lacks the suppressed line:\n%s", body)
	}

	run := fake.checkRuns[0].Summary
	if !strings.Contains(run, `Suppressed\: 1\.`) || strings.Contains(run, "maintainers") {
		t.Errorf("check run summary = %q, want the count only", run)
	}

	if !strings.Contains(stdout.String(), "Suppressed: 1.") || strings.Contains(stdout.String(), "maintainers") {
		t.Errorf("stdout = %q, want the count only", stdout.String())
	}

	sarif, ok := readOptional(t, sarifPath)
	if !ok || !strings.Contains(sarif, `"kind": "external"`) || strings.Contains(sarif, "maintainers") {
		t.Errorf("SARIF lacks the external suppression or holds the reason:\n%s", sarif)
	}
}
