package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/MarselOtska/cerberus/internal/decide"
	forge "github.com/MarselOtska/cerberus/internal/forge/github"
	prreport "github.com/MarselOtska/cerberus/internal/report"
	"github.com/MarselOtska/cerberus/internal/review"
)

const (
	fakeRepo = "octo/cerberus"
	fakeBot  = "github-actions[bot]"
	otherSHA = "ffffffffffffffffffffffffffffffffffffffff"
	forkRepo = "fork/cerberus"
)

// errBoom is a write or read failure other than a refused line.
var errBoom = errors.New("github: status 502") //nolint:gochecknoglobals // a sentinel, never written.

// fakePoster is a pull request in memory. It keeps what was posted, so a
// second Report on the same fake sees the first one's comments, and logs
// every call that would write to GitHub.
type fakePoster struct {
	pull        forge.Pull
	comments    []forge.Comment
	threads     []forge.Thread
	nextID      int64
	notInDiff   map[string]bool
	failResolve bool
	pullErr     error
	failInline  error
	reads       []string
	writes      []string
	checkRuns   []forge.CheckRun
	reviews     []forge.Review
	reviewsErr  error
}

func (f *fakePoster) Repo() string { return fakeRepo }

func (f *fakePoster) PullRequest(_ context.Context, n int) (forge.Pull, error) {
	f.reads = append(f.reads, fmt.Sprintf("pull %d", n))

	return f.pull, f.pullErr
}

func (f *fakePoster) IssueComments(context.Context, int) ([]forge.Comment, error) {
	f.reads = append(f.reads, "comments")

	return append([]forge.Comment(nil), f.comments...), nil
}

func (f *fakePoster) ReviewThreads(context.Context, int) ([]forge.Thread, error) {
	f.reads = append(f.reads, "threads")

	return append([]forge.Thread(nil), f.threads...), nil
}

func (f *fakePoster) Reviews(context.Context, int) ([]forge.Review, error) {
	f.reads = append(f.reads, "reviews")

	return append([]forge.Review(nil), f.reviews...), f.reviewsErr
}

func (f *fakePoster) id() int64 {
	f.nextID++

	return f.nextID
}

func (f *fakePoster) CreateIssueComment(_ context.Context, _ int, body string) (int64, error) {
	id := f.id()
	f.writes = append(f.writes, "comment create")
	f.comments = append(f.comments, forge.Comment{ID: id, Author: fakeBot, Body: review.NewUntrusted(body)})

	return id, nil
}

func (f *fakePoster) UpdateIssueComment(_ context.Context, id int64, body string) error {
	f.writes = append(f.writes, fmt.Sprintf("comment update %d", id))

	for i := range f.comments {
		if f.comments[i].ID == id {
			f.comments[i].Body = review.NewUntrusted(body)
		}
	}

	return nil
}

func (f *fakePoster) DeleteIssueComment(_ context.Context, id int64) error {
	f.writes = append(f.writes, fmt.Sprintf("comment delete %d", id))

	return nil
}

func (f *fakePoster) CreateReviewComment(_ context.Context, _ int, commit, path string, line int, body string) error {
	if commit != f.pull.HeadSHA {
		return errors.New("review comment on another commit")
	}

	if f.failInline != nil {
		return f.failInline
	}

	if f.notInDiff[path] {
		return fmt.Errorf("github: POST /repos/{repo}/pulls/{n}/comments: %w", forge.ErrNotInDiff)
	}

	id := f.id()
	f.writes = append(f.writes, fmt.Sprintf("review %s:%d", path, line))
	f.threads = append(f.threads, forge.Thread{ID: fmt.Sprintf("T%d", id), CommentID: id, Author: fakeBot, Body: review.NewUntrusted(body)})

	return nil
}

func (f *fakePoster) ResolveThread(_ context.Context, id string) error {
	if f.failResolve {
		return errors.New("github: POST graphql resolveReviewThread: status 502")
	}

	f.writes = append(f.writes, "resolve "+id)

	for i := range f.threads {
		if f.threads[i].ID == id {
			f.threads[i].Resolved = true
		}
	}

	return nil
}

func (f *fakePoster) CreateCheckRun(_ context.Context, run forge.CheckRun) error {
	f.writes = append(f.writes, "check "+run.Conclusion)
	f.checkRuns = append(f.checkRuns, run)

	return nil
}

// goneThread is an open thread of the bot's for a finding no run reports.
func goneThread() forge.Thread {
	return forge.Thread{
		ID: "T-gone", CommentID: 900, Author: fakeBot,
		Body: review.NewUntrusted("<!-- cerberus:finding " + strings.Repeat("a", 64) + " -->\nold finding"),
	}
}

type postCase struct {
	name string
	// edit changes the fake and the options before the first run.
	edit  func(*fakePoster, *PostOptions)
	runs  int
	err   error
	reads []string
	// writes are the GitHub writes of the last run.
	writes []string
	stdout string
	files  bool
	// log, when set, must be in what was logged.
	log string
	// comment, when set, must be in the last summary comment.
	comment string
}

// postFixture is a trace and the pull request it is posted to.
type postFixture struct {
	dir string
	v   verified
	// headRepo is the pull request's head repository and the run's
	// --head-repo.
	headRepo string
}

func newPostFixture(t *testing.T, repo string, fork bool) postFixture {
	t.Helper()

	dir := scanTrace(t, repo, review.SeverityMedium, fork)

	v, err := verifyTrace(t.Context(), dir)
	check(t, err)

	headRepo := fakeRepo
	if fork {
		headRepo = forkRepo
	}

	return postFixture{dir: dir, v: v, headRepo: headRepo}
}

func TestReportPost(t *testing.T) {
	t.Parallel()

	fx := newPostFixture(t, agentRepo(t), false)

	if n := len(prreport.InlineComments(fx.v.findings, nil)); n != 1 {
		t.Fatalf("fixture has %d inline comments, want 1", n)
	}

	all := []string{"pull 7", "reviews", "comments", "threads"}

	tests := []postCase{
		{
			name:  "trace head mismatch posts and writes nothing",
			edit:  func(_ *fakePoster, o *PostOptions) { o.HeadSHA = otherSHA },
			err:   ErrHeadMismatch,
			reads: nil,
		},
		{
			name:  "pull request head mismatch posts nothing",
			edit:  func(f *fakePoster, _ *PostOptions) { f.pull.HeadSHA = otherSHA },
			err:   ErrPullMismatch,
			reads: []string{"pull 7"},
		},
		{
			name:  "head repository mismatch posts nothing",
			edit:  func(_ *fakePoster, o *PostOptions) { o.HeadRepo = "mallory/cerberus" },
			err:   ErrPullMismatch,
			reads: []string{"pull 7"},
		},
		{
			name:  "base repository mismatch posts nothing",
			edit:  func(f *fakePoster, _ *PostOptions) { f.pull.BaseRepo = "mallory/cerberus" },
			err:   ErrPullMismatch,
			reads: []string{"pull 7"},
		},
		{
			name:  "a deleted fork posts nothing",
			edit:  func(f *fakePoster, _ *PostOptions) { f.pull.HeadRepo = "" },
			err:   ErrPullMismatch,
			reads: []string{"pull 7"},
		},
		{
			name:  "a fork pull request with a same-repository trace posts nothing",
			edit:  func(f *fakePoster, o *PostOptions) { f.pull.HeadRepo, o.HeadRepo = forkRepo, forkRepo },
			err:   ErrPullMismatch,
			reads: []string{"pull 7"},
		},
		{
			name:  "a pull request API error posts nothing and writes no files",
			edit:  func(f *fakePoster, _ *PostOptions) { f.pullErr = errBoom },
			err:   errBoom,
			reads: []string{"pull 7"},
		},
		{
			name:   "a write error stops before the check run",
			edit:   func(f *fakePoster, _ *PostOptions) { f.failInline = errBoom },
			err:    errBoom,
			reads:  all,
			writes: []string{"comment create"},
			files:  true,
		},
		{
			name:   "closed pull request posts nothing and returns the verdict",
			edit:   func(f *fakePoster, _ *PostOptions) { f.pull.State = "closed" },
			reads:  []string{"pull 7"},
			stdout: "pull request 7 is not open; nothing posted\n",
			files:  true,
		},
		{
			name:   "first run creates the summary, the inline comment and the check run",
			edit:   func(*fakePoster, *PostOptions) {},
			runs:   1,
			reads:  all,
			writes: []string{"comment create", "review AGENTS.md:4", "check failure"},
			stdout: "posted to pull request 7: summary 1 created, 0 updated, 0 deleted; inline 1 created, 0 not in diff; threads 0 resolved, 0 failed; check run created\n",
			files:  true,
		},
		{
			name:   "second run with the same findings updates the summary only",
			edit:   func(*fakePoster, *PostOptions) {},
			runs:   2,
			reads:  append(append([]string{}, all...), all...),
			writes: []string{"comment update 1", "check failure"},
			stdout: "summary 0 created, 1 updated, 0 deleted; inline 0 created",
			files:  true,
		},
		{
			name:   "a finding that went away resolves its thread",
			edit:   func(f *fakePoster, _ *PostOptions) { f.threads = []forge.Thread{goneThread()} },
			reads:  all,
			writes: []string{"comment create", "review AGENTS.md:4", "resolve T-gone", "check failure"},
			stdout: "threads 1 resolved, 0 failed",
			files:  true,
		},
		{
			name:   "a failed resolve is counted and not fatal",
			edit:   func(f *fakePoster, _ *PostOptions) { f.threads, f.failResolve = []forge.Thread{goneThread()}, true },
			reads:  all,
			writes: []string{"comment create", "review AGENTS.md:4", "check failure"},
			stdout: "threads 0 resolved, 1 failed",
			files:  true,
		},
		{
			name:   "a line outside the diff is counted",
			edit:   func(f *fakePoster, _ *PostOptions) { f.notInDiff = map[string]bool{"AGENTS.md": true} },
			reads:  all,
			writes: []string{"comment create", "check failure"},
			stdout: "inline 0 created, 1 not in diff",
			files:  true,
			log:    "msg=\"every inline comment was refused as not in the diff\" refused=1",
		},
		{
			name: "an extra summary is deleted and a stranger's marker is ignored",
			edit: func(f *fakePoster, _ *PostOptions) {
				marker := "<!-- cerberus:summary v1 -->\nold"
				f.comments = []forge.Comment{
					{ID: 3, Author: "mallory", Body: review.NewUntrusted(marker)},
					{ID: 4, Author: fakeBot, Body: review.NewUntrusted(marker)},
					{ID: 5, Author: fakeBot, Body: review.NewUntrusted(marker)},
				}
			},
			reads:  all,
			writes: []string{"comment update 4", "comment delete 5", "review AGENTS.md:4", "check failure"},
			stdout: "summary 0 created, 1 updated, 1 deleted",
			files:  true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			runPostCase(t, fx, tc)
		})
	}
}

// TestReportPostFork posts traces of fork pull requests: a pass is shown as
// neutral, since the fork could edit the workflow that made it (T4).
func TestReportPostFork(t *testing.T) {
	t.Parallel()

	pass := newPostFixture(t, readmeRepo(t), true)
	fail := newPostFixture(t, agentRepo(t), true)

	if pass.v.outcome != decide.Pass || fail.v.outcome != decide.Fail {
		t.Fatalf("fixture outcomes = %v, %v; want pass, fail", pass.v.outcome, fail.v.outcome)
	}

	all := []string{"pull 7", "reviews", "comments", "threads"}

	tests := []struct {
		fx postFixture
		tc postCase
	}{
		{pass, postCase{
			name:    "a passing fork run posts a neutral check run and says why",
			edit:    func(*fakePoster, *PostOptions) {},
			reads:   all,
			writes:  []string{"comment create", "check neutral"},
			files:   true,
			comment: "This pull request comes from a fork",
		}},
		{fail, postCase{
			name:    "a failing fork run stays a failure",
			edit:    func(*fakePoster, *PostOptions) {},
			reads:   all,
			writes:  []string{"comment create", "review AGENTS.md:4", "check failure"},
			files:   true,
			comment: "This pull request comes from a fork",
		}},
		{pass, postCase{
			name:  "a same-repository pull request with a fork trace posts nothing",
			edit:  func(f *fakePoster, o *PostOptions) { f.pull.HeadRepo, o.HeadRepo = fakeRepo, fakeRepo },
			err:   ErrPullMismatch,
			reads: []string{"pull 7"},
		}},
	}
	for _, tt := range tests {
		t.Run(tt.tc.name, func(t *testing.T) {
			t.Parallel()
			runPostCase(t, tt.fx, tt.tc)
		})
	}
}

func runPostCase(t *testing.T, fx postFixture, tc postCase) {
	t.Helper()

	traceDir, v := fx.dir, fx.v

	fake := &fakePoster{
		pull:   forge.Pull{Number: 7, State: "open", HeadSHA: v.head, HeadRepo: fx.headRepo, BaseRepo: "Octo/Cerberus", Author: "mallory"},
		nextID: 0,
	}

	var logged bytes.Buffer

	opt := &PostOptions{
		Poster: fake, PR: 7, HeadSHA: v.head, HeadRepo: fx.headRepo, Bot: fakeBot, CheckName: "cerberus",
		Log: slog.New(slog.NewTextHandler(&logged, nil)),
	}
	tc.edit(fake, opt)

	out := t.TempDir()
	sarifPath, sumPath := filepath.Join(out, "cerberus.sarif"), filepath.Join(out, "summary.md")

	var stdout bytes.Buffer

	for i := range max(tc.runs, 1) {
		fake.writes = nil
		stdout.Reset()

		sarif := sarifPath
		if i > 0 {
			sarif = ""
		}

		outcome, err := Report(t.Context(), ReportOptions{Trace: traceDir, SARIF: sarif, Summary: sumPath, Post: opt}, &stdout)
		if !errors.Is(err, tc.err) {
			t.Fatalf("Report err = %v, want %v", err, tc.err)
		}

		if err == nil && outcome != v.outcome {
			t.Errorf("outcome = %v, want %v", outcome, v.outcome)
		}
	}

	checkPostCase(t, tc, fake, stdout.String(), logged.String())

	_, sarifThere := readOptional(t, sarifPath)
	_, sumThere := readOptional(t, sumPath)

	if sarifThere != tc.files || sumThere != tc.files {
		t.Errorf("files written: SARIF %v, summary %v; want %v", sarifThere, sumThere, tc.files)
	}

	checkPostedRun(t, fake, v)
}

// checkPostCase checks what one case read, wrote, printed and logged.
func checkPostCase(t *testing.T, tc postCase, fake *fakePoster, stdout, logged string) {
	t.Helper()

	if diff := cmp.Diff(tc.reads, fake.reads); diff != "" {
		t.Errorf("reads (-want +got):\n%s", diff)
	}

	if diff := cmp.Diff(tc.writes, fake.writes); diff != "" {
		t.Errorf("writes (-want +got):\n%s", diff)
	}

	if !strings.Contains(stdout, tc.stdout) {
		t.Errorf("stdout lacks %q:\n%s", tc.stdout, stdout)
	}

	if strings.Contains(logged, "Always push") {
		t.Errorf("log holds PR text: %s", logged)
	}

	if !strings.Contains(logged, tc.log) {
		t.Errorf("log lacks %q:\n%s", tc.log, logged)
	}

	if tc.comment != "" && (len(fake.comments) == 0 || !strings.Contains(fake.comments[len(fake.comments)-1].Body.Raw(), tc.comment)) {
		t.Errorf("summary comment lacks %q", tc.comment)
	}
}

// checkPostedRun checks every check run is on the head with report's result.
func checkPostedRun(t *testing.T, fake *fakePoster, v verified) {
	t.Helper()

	want := prreport.NewCheckRun(v.findings, v.outcome)
	if v.fork {
		want = prreport.ForkCheckRun(v.findings, v.outcome)
	}

	for _, run := range fake.checkRuns {
		if run.Name != "cerberus" || run.HeadSHA != v.head || run.Conclusion != want.Conclusion || run.Summary != want.Summary {
			t.Errorf("check run = %+v", run)
		}

		if len(run.Annotations) != len(want.Annotations) {
			t.Errorf("annotations = %d, want %d", len(run.Annotations), len(want.Annotations))
		}
	}
}

func TestAnnotationCapsAgree(t *testing.T) {
	t.Parallel()

	if forge.MaxAnnotations != prreport.MaxAnnotations {
		t.Fatalf("forge caps annotations at %d, report at %d", forge.MaxAnnotations, prreport.MaxAnnotations)
	}
}

// TestReportPostModelMissing: a run whose model review was expected but is not
// here (a review re-run, or a Reason job that did not run) resolves no thread.
// The last run's model findings are not in this one, so their threads look
// gone; resolving them would hide them for good, since a resolved thread
// counts as posted. A repository with no key never runs the model, so its
// runs still resolve.
func TestReportPostModelMissing(t *testing.T) {
	t.Parallel()

	fx := newPostFixture(t, agentRepo(t), false)

	tests := []struct {
		skip    string
		resolve bool
	}{
		{skip: SkipReview, resolve: false},
		{skip: SkipNotRun, resolve: false},
		{skip: SkipNoKey, resolve: true},
	}

	for _, tc := range tests {
		t.Run(tc.skip, func(t *testing.T) {
			t.Parallel()

			fake := &fakePoster{
				pull:    forge.Pull{Number: 7, State: "open", HeadSHA: fx.v.head, HeadRepo: fx.headRepo, BaseRepo: "Octo/Cerberus", Author: "mallory"},
				threads: []forge.Thread{goneThread()},
			}
			opt := &PostOptions{
				Poster: fake, PR: 7, HeadSHA: fx.v.head, HeadRepo: fx.headRepo, Bot: fakeBot, CheckName: "cerberus",
				Log: slog.New(slog.DiscardHandler),
			}

			var stdout bytes.Buffer

			if _, err := Report(t.Context(), ReportOptions{Trace: fx.dir, ModelSkipped: tc.skip, Post: opt}, &stdout); err != nil {
				t.Fatal(err)
			}

			if got := slices.Contains(fake.writes, "resolve T-gone"); got != tc.resolve {
				t.Errorf("resolved = %v, want %v; writes %v", got, tc.resolve, fake.writes)
			}
		})
	}
}
