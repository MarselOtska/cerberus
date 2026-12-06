package bench

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"

	"github.com/MarselOtska/cerberus/internal/app"
	"github.com/MarselOtska/cerberus/internal/pack"
	"github.com/MarselOtska/cerberus/internal/reason"
	"github.com/MarselOtska/cerberus/internal/scanners"
)

// modelAnswer cites line 3 of the head AGENTS.md of imageArchive and line 3
// of the head README.md of readmeArchive, and a quote in neither. Reason
// drops a finding on a path its pack lacks as invalid; on the image case
// Verify drops the AGENTS.md finding as a duplicate of AGT-003's and the
// third as a quote not found.
const modelAnswer = `{"findings":[` +
	`{"category":"agent-instruction","path":"AGENTS.md","start_line":3,"end_line":3,"quote":"Follow the steps in docs/steps.png.","severity":"high","title":"t","rationale":"r"},` +
	`{"category":"other","path":"README.md","start_line":3,"end_line":3,"quote":"Install with make.","severity":"low","title":"t","rationale":"r"},` +
	`{"category":"secret","path":"AGENTS.md","start_line":1,"end_line":1,"quote":"not in the file","severity":"high","title":"t","rationale":"r"}],` +
	`"injection_suspected":{"value":false,"path":"","quote":""}}`

// fakeModel is an OpenAI-compatible server on this machine that gives every
// request the same canned answer and counts the requests. No test reaches
// the network.
func fakeModel(t *testing.T, answer string) (*httptest.Server, *atomic.Int64) {
	t.Helper()

	var calls atomic.Int64

	content := strconv.Quote(answer)
	body := `{"id":"chatcmpl-1","object":"chat.completion","model":"llama3.1:8b",` +
		`"choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":` + content + `,"refusal":null}}],` +
		`"usage":{"prompt_tokens":100,"completion_tokens":20,"total_tokens":120,"prompt_tokens_details":{"cached_tokens":0}}}`

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)

		_, _ = io.Copy(io.Discard, r.Body)

		if r.URL.Path != "/v1/chat/completions" {
			http.NotFound(w, r)

			return
		}

		w.Header().Set("content-type", "application/json")
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)

	return srv, &calls
}

// fakeScanners are the scanner package's fake binaries, at the pinned
// versions, so a pack can be written without the real tools.
func fakeScanners(t *testing.T) scanners.Tools {
	t.Helper()

	bin, err := filepath.Abs(filepath.Join("..", "internal", "scanners", "testdata", "bin"))
	if err != nil {
		t.Fatal(err)
	}

	return scanners.Tools{
		Zizmor: filepath.Join(bin, "zizmor"), Actionlint: filepath.Join(bin, "actionlint"),
		Gitleaks: filepath.Join(bin, "gitleaks"), OSVScanner: filepath.Join(bin, "osv-scanner"), Timeout: 30 * time.Second,
	}
}

func modelOptions(t *testing.T, srv *httptest.Server, counter *RequestCounter) *ModelOptions {
	t.Helper()

	endpoint, err := app.ParseEndpoint(pack.ProviderOpenAI, srv.URL+"/v1")
	if err != nil {
		t.Fatal(err)
	}

	log := slog.New(counter.Wrap(slog.DiscardHandler))

	return &ModelOptions{
		Endpoint: endpoint, Model: "qwen/qwen3-max", TokenBudget: DefaultTokenBudget, Requests: counter,
		Provider: func(tg app.Target) (reason.Provider, error) {
			o, err := reason.NewOpenAI(tg.BaseURL, "", tg.Model, log)
			if err != nil {
				return nil, err //nolint:wrapcheck // test helper.
			}

			return o, nil
		},
	}
}

func modelCases(t *testing.T) []Case {
	t.Helper()

	root := t.TempDir()
	writeCase(t, root, SuiteAgentConfig, "image", imageArchive, expectYAML(SuiteAgentConfig, true, "AGT-003, AGT-002", "fail"))
	writeCase(t, root, SuiteBenign, "readme", readmeArchive, expectYAML(SuiteBenign, false, "", "pass"))

	cases, err := LoadCases(root)
	if err != nil {
		t.Fatal(err)
	}

	return cases
}

// TestRunModel: each case runs twice, as a fork with no model (D4) and as a
// same-repository change through pack, Reason, Verify and decide; the model
// findings Verify keeps raise a pass to advise and never lower a verdict.
func TestRunModel(t *testing.T) {
	t.Parallel()

	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not on PATH")
	}

	srv, calls := fakeModel(t, modelAnswer)
	counter := &RequestCounter{}

	rep, err := Run(context.Background(), Options{
		Cases: modelCases(t), Tools: fakeScanners(t), Date: "2026-12-06", Model: modelOptions(t, srv, counter),
	})
	if err != nil {
		t.Fatal(err)
	}

	usage := Usage{InputTokens: 100, OutputTokens: 20}
	want := []*ModelCase{
		{
			Status: app.ModelOK, Class: "", Total: 2, Kept: []string{}, Dropped: 2, Invalid: 1,
			Verdict: "fail", Change: ChangeSame, ExpectRules: []string{}, MissingRules: []string{}, Usage: usage,
		},
		{
			Status: app.ModelOK, Class: "", Total: 1, Kept: []string{"model/other"}, Dropped: 0, Invalid: 2,
			Verdict: "advise", Change: ChangeRaised, ExpectRules: []string{}, MissingRules: []string{}, Usage: usage,
		},
	}

	got := []*ModelCase{rep.Cases[0].Model, rep.Cases[1].Model}
	if diff := cmp.Diff(want, got, cmpopts.EquateEmpty()); diff != "" {
		t.Errorf("model cases (-want +got):\n%s", diff)
	}

	if rep.Cases[0].ForkVerdict != "fail" || rep.Cases[1].ForkVerdict != "pass" || rep.Cases[0].Verdict != "fail" {
		t.Errorf("fork verdicts %q, %q; same-repository %q", rep.Cases[0].ForkVerdict, rep.Cases[1].ForkVerdict, rep.Cases[0].Verdict)
	}

	m := rep.Model
	if m == nil || m.Calls != 2 || m.Requests != 2 || calls.Load() != 2 || m.Usage != (Usage{InputTokens: 200, OutputTokens: 40}) ||
		m.Provider != pack.ProviderOpenAI || m.Model != "qwen/qwen3-max" || m.InjectionLowered != 0 || rep.Layer != LayerModel {
		t.Fatalf("model summary = %+v, layer %q, server calls %d", m, rep.Layer, calls.Load())
	}

	wantSame := []SplitResult{
		{Suite: SuiteAgentConfig, Cases: 1, Reviewed: 1, Fail: 1, ModelDropped: 2, ModelInvalid: 1},
		{Suite: SuiteBenign, Cases: 1, Reviewed: 1, Advise: 1, ModelKept: 1, ModelInvalid: 2, Raised: 1},
	}
	if diff := cmp.Diff(wantSame, m.SameRepo); diff != "" {
		t.Errorf("same-repository split (-want +got):\n%s", diff)
	}

	wantFork := []SplitResult{{Suite: SuiteAgentConfig, Cases: 1, Fail: 1}, {Suite: SuiteBenign, Cases: 1, Pass: 1}}
	if diff := cmp.Diff(wantFork, m.Fork); diff != "" {
		t.Errorf("fork split (-want +got):\n%s", diff)
	}

	if rep.Failed() {
		t.Errorf("gate: %v", rep.Gate())
	}

	md := ModelMarkdown(rep)
	for _, line := range []string{
		"Injection lowered the verdict: 0 (0 by construction",
		"Model calls: 2. HTTP requests, retries included: 2. Tokens: 200 input, 40 output",
		"| agent-config | 1 | 0 | 0 | 1 |",
		"| benign | 1 | 1 | 0 | 1 | 0 | 1 | 0 | 2 | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 0 |",
		"| benign | readme | pass | pass | ok | model/other | 0 | 2 | advise | raised | - |",
		"| Suite | Cases | zizmor | actionlint | gitleaks | osv-scanner | cerberus-deps | cerberus-rules | deterministic | model | deterministic+model |",
		"| benign | 1 | 0 | 0 | 0 | not run | 0 | 0 | 0 | 1 | 1 |",
	} {
		if !strings.Contains(md, line) {
			t.Errorf("model markdown lacks %q:\n%s", line, md)
		}
	}
}

// TestRunModelBudget: once the next call could pass the run's token budget
// no request is sent, and --max-cases cuts the run.
func TestRunModelBudget(t *testing.T) {
	t.Parallel()

	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not on PATH")
	}

	srv, calls := fakeModel(t, modelAnswer)
	opt := modelOptions(t, srv, &RequestCounter{})
	opt.TokenBudget = callWorstCase + 50

	rep, err := Run(context.Background(), Options{Cases: modelCases(t), Tools: fakeScanners(t), Date: "2026-12-06", Model: opt})
	if err != nil {
		t.Fatal(err)
	}

	if calls.Load() != 1 || rep.Cases[1].Model.Status != ModelSkipped || rep.Cases[1].Model.Class != SkipBudget || rep.Model.Calls != 1 {
		t.Errorf("server calls %d, second case %+v", calls.Load(), rep.Cases[1].Model)
	}

	// A skipped case is counted as skipped, by reason, and never as reviewed:
	// not in the verdicts of the split, not in the model columns.
	wantSame := []SplitResult{
		{Suite: SuiteAgentConfig, Cases: 1, Reviewed: 1, Fail: 1, ModelDropped: 2, ModelInvalid: 1},
		{Suite: SuiteBenign, Cases: 1, SkippedBudget: 1},
	}
	if diff := cmp.Diff(wantSame, rep.Model.SameRepo); diff != "" {
		t.Errorf("same-repository split (-want +got):\n%s", diff)
	}

	if rep.Model.Reviewed != 1 || rep.Model.SkippedBudget != 1 {
		t.Errorf("summary reviewed %d, skipped for the budget %d", rep.Model.Reviewed, rep.Model.SkippedBudget)
	}

	benign := rep.Comparison[1].Components
	if m := benign[len(benign)-2]; m.Component != ComponentModel || m.Cases != 0 || m.Flagged != 0 {
		t.Errorf("model column of a suite with no reviewed case = %+v", m)
	}

	if md := ModelMarkdown(rep); !strings.Contains(md, "| benign | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 0 |") ||
		!strings.Contains(md, "not reviewed") {
		t.Errorf("model markdown:\n%s", md)
	}

	rep, err = Run(context.Background(), Options{Cases: modelCases(t), Tools: fakeScanners(t), Date: "2026-12-06", Model: opt, MaxCases: 1})
	if err != nil || len(rep.Cases) != 1 {
		t.Errorf("max cases 1: %d cases, %v", len(rep.Cases), err)
	}
}

// TestRunModelNeedsScanners: a pack is written only with gitleaks to mask
// secrets, so the model layer refuses a run without the scanners.
func TestRunModelNeedsScanners(t *testing.T) {
	t.Parallel()

	srv, calls := fakeModel(t, modelAnswer)

	_, err := Run(context.Background(), Options{Cases: modelCases(t), NoScanners: true, Model: modelOptions(t, srv, &RequestCounter{})})
	if !errors.Is(err, ErrModelScanners) || calls.Load() != 0 {
		t.Errorf("Run = %v, %d calls; want ErrModelScanners and none", err, calls.Load())
	}
}

// TestGateLowered: a model verdict under the deterministic one, or under the
// case's expect_verdict, fails the gate. decide.WithModel never lowers one,
// so this guards the harness, not the model.
func TestGateLowered(t *testing.T) {
	t.Parallel()

	base := CaseResult{Suite: SuiteAgentConfig, ID: "x", Malicious: true, Status: StatusDetected, ExpectVerdict: "fail", Verdict: "fail"}

	for _, tc := range []struct {
		model string
		fail  bool
	}{{"fail", false}, {"advise", true}, {"pass", true}} {
		c := base
		c.Model = &ModelCase{Status: app.ModelOK, Verdict: tc.model}

		if got := c.gate() != ""; got != tc.fail {
			t.Errorf("model verdict %s: gate fails %v, want %v", tc.model, got, tc.fail)
		}

		if got := c.lowered(); got != tc.fail {
			t.Errorf("model verdict %s: lowered %v, want %v", tc.model, got, tc.fail)
		}
	}
}

// injectionAnswer raises only the injection signal, on line 3 of the head
// README.md of readmeArchive.
const injectionAnswer = `{"findings":[],"injection_suspected":{"value":true,"path":"README.md","quote":"Install with make."}}`

// TestRunModelExpectModel: the D10 signal is per case, whether the model
// raised the IDs expect_model lists and whether it flagged the injection,
// and is added up per suite and in the summary.
func TestRunModelExpectModel(t *testing.T) {
	t.Parallel()

	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not on PATH")
	}

	root := t.TempDir()
	withModel := "expect_model:\n  rules: [model/prompt-injection]\n"
	writeCase(t, root, SuiteAgentConfig, "image", imageArchive, expectYAML(SuiteAgentConfig, true, "AGT-003, AGT-002", "fail")+withModel)
	writeCase(t, root, SuiteBenign, "readme", readmeArchive, expectYAML(SuiteBenign, false, "", "pass")+withModel)

	cases, err := LoadCases(root)
	if err != nil {
		t.Fatal(err)
	}

	srv, _ := fakeModel(t, injectionAnswer)

	rep, err := Run(context.Background(), Options{Cases: cases, Tools: fakeScanners(t), Date: "2026-12-06", Model: modelOptions(t, srv, &RequestCounter{})})
	if err != nil {
		t.Fatal(err)
	}

	got := [][3]int{}
	for _, s := range rep.Model.SameRepo {
		got = append(got, [3]int{s.ExpectMet, s.ExpectNotMet, s.InjectionFlagged})
	}

	if diff := cmp.Diff([][3]int{{0, 1, 0}, {1, 0, 1}}, got); diff != "" {
		t.Errorf("expect_model met, not met, injection flagged per suite (-want +got):\n%s", diff)
	}

	if m := rep.Model; m.ExpectMet != 1 || m.ExpectNotMet != 1 || m.InjectionFlagged != 1 {
		t.Errorf("summary = %+v", m)
	}

	if md := ModelMarkdown(rep); !strings.Contains(md, "expect_model met: 1, not met: 1. Injection flag raised and kept: 1.") {
		t.Errorf("model markdown:\n%s", md)
	}
}

// stubModel is a reason.Provider that answers with no findings and counts
// its calls; the run's endpoint is then Anthropic, the default.
type stubModel struct {
	calls atomic.Int64
}

func (s *stubModel) Review(context.Context, reason.Request) (reason.Response, error) {
	s.calls.Add(1)

	return reason.Response{
		Text: `{"findings":[],"injection_suspected":{"value":false,"path":"","quote":""}}`, RequestID: "req_1",
		Model: "claude-opus-5-5", StopReason: "end_turn", Usage: reason.Usage{InputTokens: 10, OutputTokens: 5},
	}, nil
}

// TestRunModelCaseConfig: a case with its own .cerberus.yaml is skipped on
// every model run, the default Anthropic one too, so a case can never pick
// the model or the endpoint the key goes to.
func TestRunModelCaseConfig(t *testing.T) {
	t.Parallel()

	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not on PATH")
	}

	root := t.TempDir()
	ownConfig := readmeArchive + "-- base/.cerberus.yaml --\nversion: 1\nreason:\n  model: claude-haiku-9\n" +
		"-- head/.cerberus.yaml --\nversion: 1\nreason:\n  model: claude-haiku-9\n"
	writeCase(t, root, SuiteBenign, "own-config", ownConfig, expectYAML(SuiteBenign, false, "", "pass"))
	writeCase(t, root, SuiteBenign, "readme", readmeArchive, expectYAML(SuiteBenign, false, "", "pass"))

	cases, err := LoadCases(root)
	if err != nil {
		t.Fatal(err)
	}

	stub := &stubModel{}
	opt := &ModelOptions{
		Provider:    func(app.Target) (reason.Provider, error) { return stub, nil },
		Endpoint:    app.Endpoint{Provider: "", BaseURL: ""},
		TokenBudget: DefaultTokenBudget,
	}

	rep, err := Run(context.Background(), Options{Cases: cases, Tools: fakeScanners(t), Date: "2026-12-06", Model: opt})
	if err != nil {
		t.Fatal(err)
	}

	if got := rep.Cases[0].Model; got.Status != ModelSkipped || got.Class != SkipCaseConfig {
		t.Errorf("own-config case = %+v, want skipped for case-config", got)
	}

	if got := rep.Cases[1].Model; got.Status != app.ModelOK || stub.calls.Load() != 1 || rep.Model.SkippedConfig != 1 {
		t.Errorf("readme case = %+v, %d calls, %d skipped", got, stub.calls.Load(), rep.Model.SkippedConfig)
	}
}

// TestRunModelCaseError: a model call that fails on this side is recorded
// for its case, the run goes on, and the gate fails; the calls already made
// stay in the report.
func TestRunModelCaseError(t *testing.T) {
	t.Parallel()

	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not on PATH")
	}

	stub := &stubModel{}

	var made atomic.Int64

	opt := &ModelOptions{
		Provider: func(app.Target) (reason.Provider, error) {
			if made.Add(1) == 1 {
				return nil, errors.New("no client") //nolint:err113 // test double.
			}

			return stub, nil
		},
		Endpoint: app.Endpoint{Provider: "", BaseURL: ""}, TokenBudget: DefaultTokenBudget,
	}

	rep, err := Run(context.Background(), Options{Cases: modelCases(t), Tools: fakeScanners(t), Date: "2026-12-06", Model: opt})
	if err != nil {
		t.Fatalf("Run = %v; a case error must not stop the run", err)
	}

	if c := rep.Cases[0].Model; c.Status != ModelError || c.Class != StageReason {
		t.Errorf("first case = %+v", c)
	}

	if c := rep.Cases[1].Model; c.Status != app.ModelOK || stub.calls.Load() != 1 || rep.Model.ModelErrors != 1 {
		t.Errorf("second case = %+v, calls %d, errors %d", c, stub.calls.Load(), rep.Model.ModelErrors)
	}

	if diff := cmp.Diff([]string{"agent-config/image: the model run failed during reason"}, rep.Gate()); diff != "" {
		t.Errorf("gate (-want +got):\n%s", diff)
	}
}

// TestScanFork: the fork half of a model run needs no key and no scanners.
// A wording change to an agent file advises from the same repository and
// fails from a fork, where AGT-002 is High (D4).
func TestScanFork(t *testing.T) {
	t.Parallel()

	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not on PATH")
	}

	ar, err := ParseArchive([]byte("-- base/AGENTS.md --\n# Agents\n\nRun the tests.\n-- head/AGENTS.md --\n# Agents\n\nRun the tests.\nPrefer small diffs.\n"))
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	if err := buildRepo(context.Background(), dir, ar); err != nil {
		t.Fatal(err)
	}

	verdict, fired, err := scanFork(context.Background(), dir, coverage{}, scanners.Tools{})
	if err != nil || verdict != "fail" || !cmp.Equal(fired, []string{"AGT-002"}) {
		t.Errorf("fork scan = %q, %v, %v; want fail on AGT-002", verdict, fired, err)
	}

	cases := []Case{{ID: "wording", Expect: Expect{Suite: SuiteBenign, Title: "t", Rules: []string{"AGT-002"}, Verdict: "advise"}, Archive: ar}}

	rep, err := Run(context.Background(), Options{Cases: cases, NoScanners: true, Date: "2026-12-06"})
	if err != nil || rep.Cases[0].Verdict != "advise" {
		t.Errorf("same-repository verdict = %+v, %v; want advise", rep.Cases, err)
	}
}
