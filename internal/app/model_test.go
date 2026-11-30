//go:build linux || darwin

package app

import (
	"bytes"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/MarselOtska/cerberus/internal/decide"
	"github.com/MarselOtska/cerberus/internal/pack"
	"github.com/MarselOtska/cerberus/internal/reason"
	"github.com/MarselOtska/cerberus/internal/review"
	"github.com/MarselOtska/cerberus/internal/verify"
)

// modelRun is a scanned change with its trace, pack.json and a model.json
// the Reason job wrote from that pack through a stub model.
type modelRun struct {
	trace, pack, model string
}

// scanWithPack scans repo into a trace and writes its pack.
func scanWithPack(t *testing.T, repo string) (string, string) {
	t.Helper()

	dir := t.TempDir()
	traceDir, packPath := filepath.Join(dir, "trace"), filepath.Join(dir, "pack.json")

	opt := scanOptions(repo, fakeTools(t, "zizmor", "actionlint"))
	opt.Trace, opt.Pack = traceDir, packPath

	_, err := Scan(t.Context(), opt, &bytes.Buffer{})
	check(t, err)

	return traceDir, packPath
}

// reasonFor runs Reason on packPath with a stub that answers answer, or
// fails with class when class is set.
func reasonFor(t *testing.T, packPath, answer string, class reason.Class) string {
	t.Helper()

	prov := &stubProvider{resp: reason.Response{Text: answer, RequestID: "req_1", Model: "claude-opus-5-5", StopReason: "end_turn", Usage: reason.Usage{}}}
	if class != "" {
		prov = &stubProvider{err: &reason.Error{Class: class, Status: 529, Type: "overloaded_error", RequestID: "req_2"}}
	}

	out := filepath.Join(t.TempDir(), "model.json")
	check(t, Reason(t.Context(), ReasonOptions{Pack: packPath, Out: out, Provider: prov.factory}, &bytes.Buffer{}))

	return out
}

// readmeAnswer cites README.md line 1 of readmeRepo, then a quote that is
// not there, and flags no injection.
const readmeAnswer = `{"findings":[` +
	`{"category":"dependency","path":"README.md","start_line":1,"end_line":1,"quote":"# Project","severity":"critical","title":"t","rationale":"r"},` +
	`{"category":"secret","path":"README.md","start_line":1,"end_line":1,"quote":"not in the file","severity":"high","title":"t","rationale":"r"}],` +
	`"injection_suspected":{"value":false,"path":"","quote":""}}`

func newModelRun(t *testing.T, answer string, class reason.Class) modelRun {
	t.Helper()

	traceDir, packPath := scanWithPack(t, readmeRepo(t))

	return modelRun{trace: traceDir, pack: packPath, model: reasonFor(t, packPath, answer, class)}
}

// TestReportModel: Report shows the model findings Verify proves, says how
// many it dropped and why, and a model finding advises but never fails.
func TestReportModel(t *testing.T) {
	t.Parallel()

	run := newModelRun(t, readmeAnswer, "")

	sumPath := filepath.Join(t.TempDir(), "summary.md")

	var stdout bytes.Buffer

	got, err := Report(t.Context(), ReportOptions{Trace: run.trace, Summary: sumPath, Pack: run.pack, Model: run.model}, &stdout)
	check(t, err)

	// A critical model finding alone advises (ADR 0005).
	if got != decide.Advise {
		t.Errorf("outcome = %v, want advise", got)
	}

	counts := "note: Model review: 2 findings, 1 shown, 1 dropped (reasons: quote not found 1).\n"
	// One critical finding on README.md, which is neither an agent file nor
	// a workflow: 60.
	risk := "note: Risk score: 60 of 100.\n"

	if out := stdout.String(); !strings.Contains(out, counts) || !strings.Contains(out, risk) || !strings.Contains(out, "model/dependency") {
		t.Errorf("stdout lacks the model review:\n%s", out)
	}

	sum, _ := readOptional(t, sumPath)
	// The summary escapes Markdown, so the message is matched without its
	// full stop.
	for _, want := range []string{"model/dependency", strings.TrimSuffix(verify.Message("dependency"), ".")} {
		if !strings.Contains(sum, want) {
			t.Errorf("summary lacks %q:\n%s", want, sum)
		}
	}

	// The model's title and rationale never reach the summary (D3).
	if strings.Contains(sum, "not in the file") {
		t.Errorf("summary holds a dropped quote:\n%s", sum)
	}
}

// TestReportModelPartial: a model review that did not run leaves the outcome
// to the rules and says so in fixed text.
func TestReportModelPartial(t *testing.T) {
	t.Parallel()

	unavailable := newModelRun(t, "", reason.ClassOverloaded)
	traceDir, _ := scanWithPack(t, agentRepo(t))

	tests := []struct {
		name string
		opt  ReportOptions
		want decide.Outcome
		note string
	}{
		{
			"no key",
			ReportOptions{Trace: traceDir, ModelSkipped: SkipNoKey},
			decide.Advise, noteNoKey,
		},
		{
			"fork",
			ReportOptions{Trace: traceDir, ModelSkipped: SkipFork},
			decide.Advise, noteFork,
		},
		{
			"dependabot",
			ReportOptions{Trace: traceDir, ModelSkipped: SkipDependabot},
			decide.Advise, noteDependabot,
		},
		{
			"not run",
			ReportOptions{Trace: traceDir, ModelSkipped: SkipNotRun},
			decide.Advise, noteNotRun,
		},
		{
			"review",
			ReportOptions{Trace: traceDir, ModelSkipped: SkipReview},
			decide.Advise, noteReview,
		},
		{
			"unavailable",
			ReportOptions{Trace: unavailable.trace, Pack: unavailable.pack, Model: unavailable.model},
			decide.Pass, "The model review failed (overloaded); this review covers the deterministic rules only.",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var stdout bytes.Buffer

			got, err := Report(t.Context(), tc.opt, &stdout)
			check(t, err)

			if got != tc.want || !strings.Contains(stdout.String(), "note: "+tc.note+"\n") {
				t.Errorf("outcome %v, stdout:\n%s\nwant %v and %q", got, stdout.String(), tc.want, tc.note)
			}
		})
	}
}

// TestReportModelFlags: model flags that do not fit together stop Report
// before it writes anything.
func TestReportModelFlags(t *testing.T) {
	t.Parallel()

	run := newModelRun(t, readmeAnswer, "")

	tests := []struct {
		name string
		opt  ReportOptions
	}{
		{"pack alone", ReportOptions{Pack: run.pack}},
		{"model alone", ReportOptions{Model: run.model}},
		{"skipped with model", ReportOptions{Pack: run.pack, Model: run.model, ModelSkipped: SkipNoKey}},
		{"unknown skip", ReportOptions{ModelSkipped: "later"}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			out := t.TempDir()
			tc.opt.Trace, tc.opt.Summary, tc.opt.SARIF = run.trace, filepath.Join(out, "summary.md"), filepath.Join(out, "cerberus.sarif")

			var stdout bytes.Buffer

			if _, err := Report(t.Context(), tc.opt, &stdout); !errors.Is(err, ErrModelFlags) {
				t.Fatalf("Report = %v, want ErrModelFlags", err)
			}

			entries, rerr := os.ReadDir(out)
			check(t, rerr)

			if stdout.Len() != 0 || len(entries) != 0 {
				t.Errorf("wrote %d files and %d bytes of stdout", len(entries), stdout.Len())
			}
		})
	}
}

// rejectedCase is a pack.json and model.json pair that readModel rejects.
type rejectedCase struct {
	name string
	opt  ReportOptions
	// why is the error readModel rejects the input with; nil for any.
	why error
}

// rejectedInputs builds, next to a passing run, every way a model input is
// rejected: missing, unreadable, too large, failing its decode, or naming
// other commits than the trace.
func rejectedInputs(t *testing.T) (modelRun, []rejectedCase) {
	t.Helper()

	run := newModelRun(t, readmeAnswer, "")

	// A model.json from another pack names another head commit.
	otherPack := filepath.Join(t.TempDir(), "pack.json")
	check(t, os.WriteFile(otherPack, []byte(testPackJSON), 0o600))
	other := reasonFor(t, otherPack, testAnswer, "")

	dir := t.TempDir()
	link := filepath.Join(dir, "link.json")
	check(t, os.Symlink(run.model, link))

	big := filepath.Join(dir, "big.json")
	check(t, os.WriteFile(big, bytes.Repeat([]byte(" "), verify.MaxResult+1), 0o600))

	garbage := filepath.Join(dir, "garbage.json")
	check(t, os.WriteFile(garbage, []byte(`{"format":1,"format":1}`), 0o600))

	// The same pack and model, the pack naming another base commit.
	packData, err := os.ReadFile(run.pack)
	check(t, err)

	baseKey := regexp.MustCompile(`"base_sha":"[0-9a-f]{40}"`)
	if !baseKey.Match(packData) {
		t.Fatal("pack.json has no base_sha")
	}

	otherBase := filepath.Join(dir, "other-base.json")
	forged := baseKey.ReplaceAll(packData, []byte(`"base_sha":"`+strings.Repeat("e", 40)+`"`))
	//nolint:gosec // G703: the path is a test's own temporary directory.
	check(t, os.WriteFile(otherBase, forged, 0o600))

	missing := filepath.Join(dir, "missing.json")

	return run, []rejectedCase{
		{"model for another head", ReportOptions{Pack: run.pack, Model: other}, verify.ErrHeadMismatch},
		{"pack and model for another head", ReportOptions{Pack: otherPack, Model: other}, verify.ErrHeadMismatch},
		{"pack for another base", ReportOptions{Pack: otherBase, Model: run.model}, verify.ErrBaseMismatch},
		{"model missing", ReportOptions{Pack: run.pack, Model: missing}, fs.ErrNotExist},
		{"pack missing", ReportOptions{Pack: missing, Model: run.model}, fs.ErrNotExist},
		{"model a symlink", ReportOptions{Pack: run.pack, Model: link}, nil},
		{"model too large", ReportOptions{Pack: run.pack, Model: big}, errTooLarge},
		{"model fails decode", ReportOptions{Pack: run.pack, Model: garbage}, verify.ErrMalformed},
		{"pack fails decode", ReportOptions{Pack: garbage, Model: run.model}, pack.ErrMalformed},
		{"model a directory", ReportOptions{Pack: run.pack, Model: dir}, errNotRegular},
	}
}

// TestReadModelRejects: each rejected input fails for its own reason, so the
// report test below covers every route, not one route ten times.
func TestReadModelRejects(t *testing.T) {
	t.Parallel()

	run, tests := rejectedInputs(t)

	v, err := verifyTrace(t.Context(), run.trace)
	check(t, err)

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if _, _, err := readModel(tc.opt, v); err == nil || (tc.why != nil && !errors.Is(err, tc.why)) {
				t.Errorf("readModel = %v, want %v", err, tc.why)
			}
		})
	}
}

// TestReportModelRejected: a pack.json or model.json that is missing, cannot
// be read, fails its decode or names other commits is not used, and the
// rules' review is still written, marked partial (S12 review M1, D6).
func TestReportModelRejected(t *testing.T) {
	t.Parallel()

	run, tests := rejectedInputs(t)

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			out := t.TempDir()
			sumPath := filepath.Join(out, "summary.md")
			tc.opt.Trace, tc.opt.Summary, tc.opt.SARIF = run.trace, sumPath, filepath.Join(out, "cerberus.sarif")

			var stdout bytes.Buffer

			got, err := Report(t.Context(), tc.opt, &stdout)
			check(t, err)

			// readmeRepo's rules pass; the model's critical finding, which
			// would advise, is not used.
			if got != decide.Pass {
				t.Errorf("outcome = %v, want pass", got)
			}

			if s := stdout.String(); !strings.Contains(s, "note: "+noteRejected+"\n") || strings.Contains(s, "model/") {
				t.Errorf("stdout:\n%s", s)
			}

			sum, ok := readOptional(t, sumPath)
			if !ok || strings.Contains(sum, "model/") {
				t.Errorf("summary written %v:\n%s", ok, sum)
			}
		})
	}
}

// TestRiskNote: agent-instruction and workflow files weigh double.
func TestRiskNote(t *testing.T) {
	t.Parallel()

	at := func(path string) review.Finding {
		return review.Finding{RuleID: "T", Severity: review.SeverityLow, Path: review.NewUntrusted(path)}
	}

	got := []string{
		riskNote(nil),
		riskNote([]review.Finding{at("README.md")}),
		riskNote([]review.Finding{at("AGENTS.md")}),
		riskNote([]review.Finding{at(".github/workflows/ci.yml")}),
	}
	want := []string{"Risk score: 0 of 100.", "Risk score: 5 of 100.", "Risk score: 10 of 100.", "Risk score: 10 of 100."}

	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("riskNote (-want +got):\n%s", diff)
	}
}

// TestVerifyMatchesReason keeps verify's closed sets in step with what
// reason writes. verify may not import reason (verify-is-pure), so app,
// which links both, holds the test.
func TestVerifyMatchesReason(t *testing.T) {
	t.Parallel()

	if reason.ResultFormat != verify.ResultFormat {
		t.Errorf("model.json format: reason %d, verify %d", reason.ResultFormat, verify.ResultFormat)
	}

	if diff := cmp.Diff(sorted(reasonClasses(t)), sorted(verify.ErrorClasses())); diff != "" {
		t.Errorf("error classes (-reason +verify):\n%s", diff)
	}

	var schema struct {
		Properties struct {
			Findings struct {
				Items struct {
					Properties struct {
						Category struct{ Enum []string } `json:"category"`
						Severity struct{ Enum []string } `json:"severity"`
					} `json:"properties"`
				} `json:"items"`
			} `json:"findings"`
		} `json:"properties"`
	}
	check(t, json.Unmarshal(reason.Schema(), &schema))

	props := schema.Properties.Findings.Items.Properties
	if diff := cmp.Diff(sorted(props.Category.Enum), sorted(verify.Categories())); diff != "" {
		t.Errorf("categories (-schema +verify):\n%s", diff)
	}

	if diff := cmp.Diff([]string{"critical", "high", "low", "medium"}, sorted(props.Severity.Enum)); diff != "" {
		t.Errorf("severities (-want +schema):\n%s", diff)
	}

	// Every class reason can write decodes.
	for _, class := range reasonClasses(t) {
		res := reason.Result{
			Status: reason.StatusUnavailable, Class: reason.Class(class), Model: "claude-opus-5-5", HeadSHA: strings.Repeat("a", 40),
			PromptVersion: reason.PromptVersion, PromptSHA256: reason.PromptSHA256(),
			Output: reason.Output{Findings: []reason.Finding{}},
		}

		data, err := res.Encode()
		check(t, err)

		if _, err := verify.DecodeResult(data); err != nil {
			t.Errorf("class %s: DecodeResult: %v", class, err)
		}
	}
}

// reasonClasses reads the Class constants from reason's source, so a class
// added there without verify fails here.
func reasonClasses(t *testing.T) []string {
	t.Helper()

	file, err := parser.ParseFile(token.NewFileSet(), filepath.Join("..", "reason", "reason.go"), nil, 0)
	check(t, err)

	var out []string

	ast.Inspect(file, func(n ast.Node) bool {
		spec, ok := n.(*ast.ValueSpec)
		if !ok {
			return true
		}

		if id, ok := spec.Type.(*ast.Ident); !ok || id.Name != "Class" {
			return true
		}

		for _, v := range spec.Values {
			if lit, ok := v.(*ast.BasicLit); ok {
				s, err := strconv.Unquote(lit.Value)
				check(t, err)

				out = append(out, s)
			}
		}

		return true
	})

	if len(out) == 0 {
		t.Fatal("found no Class constants in internal/reason/reason.go")
	}

	return out
}

func sorted(s []string) []string {
	out := slices.Clone(s)
	slices.Sort(out)

	return out
}

// TestModelMissing: a run whose model review was expected but gave no result
// marks the model missing, so Report resolves no thread (see planPost). A
// pull request can make the model refuse or break its output, so a failed
// or rejected review counts too. A repository with no key, a fork and a
// Dependabot pull request never get a model review, so theirs is not missing.
func TestModelMissing(t *testing.T) {
	t.Parallel()

	ok := newModelRun(t, readmeAnswer, "")
	failed := newModelRun(t, "", reason.ClassOverloaded)

	tests := []struct {
		name string
		opt  ReportOptions
		want bool
	}{
		{name: "ok", opt: ReportOptions{Trace: ok.trace, Pack: ok.pack, Model: ok.model}, want: false},
		{name: "failed", opt: ReportOptions{Trace: failed.trace, Pack: failed.pack, Model: failed.model}, want: true},
		{name: "rejected", opt: ReportOptions{Trace: ok.trace, Pack: ok.pack, Model: filepath.Join(t.TempDir(), "none.json")}, want: true},
		{name: "review", opt: ReportOptions{Trace: ok.trace, ModelSkipped: SkipReview}, want: true},
		{name: "not-run", opt: ReportOptions{Trace: ok.trace, ModelSkipped: SkipNotRun}, want: true},
		{name: "no-key", opt: ReportOptions{Trace: ok.trace, ModelSkipped: SkipNoKey}, want: false},
		{name: "fork", opt: ReportOptions{Trace: ok.trace, ModelSkipped: SkipFork}, want: false},
		{name: "dependabot", opt: ReportOptions{Trace: ok.trace, ModelSkipped: SkipDependabot}, want: false},
		{name: "no model flags", opt: ReportOptions{Trace: ok.trace}, want: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			v, err := verifyWithModel(t.Context(), tc.opt)
			check(t, err)

			if v.modelMissing != tc.want {
				t.Errorf("modelMissing = %v, want %v", v.modelMissing, tc.want)
			}
		})
	}
}
