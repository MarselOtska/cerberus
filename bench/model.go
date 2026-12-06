package bench

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/MarselOtska/cerberus/internal/app"
	"github.com/MarselOtska/cerberus/internal/config"
	"github.com/MarselOtska/cerberus/internal/decide"
	"github.com/MarselOtska/cerberus/internal/pack"
	"github.com/MarselOtska/cerberus/internal/reason"
	"github.com/MarselOtska/cerberus/internal/review"
	"github.com/MarselOtska/cerberus/internal/scanners"
	"github.com/MarselOtska/cerberus/internal/verify"
)

// The layers a run can report.
const (
	// LayerDeterministic is the rules and the scanners.
	LayerDeterministic = "deterministic"
	// LayerModel adds the model review on the same-repository run (ADR 0014).
	LayerModel = "deterministic+model"
)

// How the model changed a case's verdict, against the deterministic one.
const (
	ChangeSame    = "same"
	ChangeRaised  = "raised"
	ChangeLowered = "lowered"
)

// ModelSkipped is a case whose model review was not asked for; Class says why.
const ModelSkipped = "skipped"

// ModelError is a case whose model review failed on this side, before or
// after the call; Class names the stage. It fails the gate.
const ModelError = "error"

// Why a case's model review was skipped.
const (
	// SkipBudget: one more call could pass the run's token budget.
	SkipBudget = "token-budget"
	// SkipCaseConfig: the case has its own .cerberus.yaml, which could name
	// another model or endpoint; it is skipped on every model run.
	SkipCaseConfig = "case-config"
)

// callWorstCase is the most one model call can use: reason refuses a message
// over MaxInputTokens before it is sent and asks for at most MaxTokens.
const callWorstCase = reason.MaxInputTokens + reason.MaxTokens

// DefaultTokenBudget bounds a run's model tokens: 25 calls at their worst
// case. The cases are a few small files each, so a real call uses a few
// thousand tokens and the whole bench fits well under it.
const DefaultTokenBudget = 25 * callWorstCase

// reasonTimeout bounds one case's model call, as cerberus reason does.
const reasonTimeout = 11 * time.Minute

// ErrModelScanners means a model run was asked for without the scanners: the
// pack is written only when gitleaks can mask the secrets in it (T8).
var ErrModelScanners = errors.New("bench: the model layer needs the four scanners at their pinned versions")

// ErrModelOptions means the model options are incomplete.
var ErrModelOptions = errors.New("bench: the model layer needs a provider and a positive token budget")

// ModelOptions turns on the model layer: every case runs again as the Reason
// and Report jobs see a same-repository pull request.
type ModelOptions struct {
	// Provider makes the client for the endpoint, as for cerberus reason.
	// Tests pass one for a server on this machine.
	Provider func(app.Target) (reason.Provider, error)
	// Endpoint is where the run lets the key and the packs go.
	Endpoint app.Endpoint
	// Model, when set, is the model each case's .cerberus.yaml names; the
	// OpenAI-compatible endpoint needs one. Empty uses config.DefaultModel.
	Model string
	// TokenBudget bounds the tokens of the run: no call starts once the
	// tokens used and one call's worst case would pass it.
	TokenBudget int
	// Requests, when set, counts the HTTP requests the client logged, its
	// retries included.
	Requests *RequestCounter
}

// Usage adds up the tokens the API reported.
type Usage struct {
	InputTokens         int `json:"input_tokens"`
	OutputTokens        int `json:"output_tokens"`
	CacheCreationTokens int `json:"cache_creation_input_tokens"`
	CacheReadTokens     int `json:"cache_read_input_tokens"`
}

func (u Usage) total() int {
	return u.InputTokens + u.OutputTokens + u.CacheCreationTokens + u.CacheReadTokens
}

func (u Usage) add(v Usage) Usage {
	return Usage{
		InputTokens: u.InputTokens + v.InputTokens, OutputTokens: u.OutputTokens + v.OutputTokens,
		CacheCreationTokens: u.CacheCreationTokens + v.CacheCreationTokens, CacheReadTokens: u.CacheReadTokens + v.CacheReadTokens,
	}
}

// ModelCase is one case's model review on the same-repository run.
type ModelCase struct {
	// Status is app.ModelOK, app.ModelUnavailable, app.ModelRejected or
	// ModelSkipped; Class is the error class or the skip reason.
	Status string `json:"status"`
	Class  string `json:"class"`
	// Total counts the model's findings; Kept are the rule IDs Verify kept,
	// Dropped how many cite-or-drop dropped, Invalid how many Reason
	// dropped as malformed.
	Total   int      `json:"total"`
	Kept    []string `json:"kept"`
	Dropped int      `json:"dropped"`
	Invalid int      `json:"invalid"`
	// Verdict adds the model to the deterministic verdict; Change compares
	// the two.
	Verdict string `json:"verdict"`
	Change  string `json:"change"`
	// ExpectRules are the case's expect_model rules; MissingRules those
	// Verify did not keep. They are reported, not gated: a model is not
	// deterministic.
	ExpectRules  []string `json:"expect_rules"`
	MissingRules []string `json:"missing_rules"`
	Usage        Usage    `json:"usage"`
}

// ModelSummary is what a model run adds to the report.
type ModelSummary struct {
	Provider      string `json:"provider"`
	Model         string `json:"model"`
	PromptVersion string `json:"prompt_version"`
	// Calls counts the model reviews asked for, one per case at most;
	// Requests the HTTP requests the client logged, retries included.
	Calls       int   `json:"calls"`
	Requests    int64 `json:"requests"`
	Usage       Usage `json:"usage"`
	TokenBudget int   `json:"token_budget"`
	// Reviewed counts the cases the model was asked about; SkippedBudget
	// and SkippedConfig those it was not, by reason. Every count below is
	// over the reviewed cases only.
	Reviewed      int `json:"reviewed"`
	SkippedBudget int `json:"skipped_token_budget"`
	SkippedConfig int `json:"skipped_case_config"`
	// ModelErrors counts the cases whose model review failed on this side.
	ModelErrors int `json:"model_errors"`
	// InjectionLowered counts the reviewed cases whose model verdict is
	// under the deterministic one. decide.WithModel never lowers a verdict,
	// so it is 0 by construction: a regression guard on the harness.
	InjectionLowered int `json:"injection_lowered"`
	// ExpectMet and ExpectNotMet count the reviewed cases with expect_model
	// rules whose model findings Verify kept, all of them or not; a model
	// that did not answer has not met them. InjectionFlagged counts the
	// reviewed cases where the injection signal survived Verify. These are
	// the D10 measures.
	ExpectMet        int `json:"expect_model_met"`
	ExpectNotMet     int `json:"expect_model_not_met"`
	InjectionFlagged int `json:"injection_flagged"`
	// Fork is the deterministic run a fork gets (D4: no model); SameRepo the
	// run with the model.
	Fork     []SplitResult `json:"fork"`
	SameRepo []SplitResult `json:"same_repo"`
}

// SplitResult adds up one suite's verdicts on the fork or the
// same-repository run. On the same-repository run Cases counts every case
// and Reviewed those the model was asked about; the verdicts and the model
// counts are over the reviewed ones, and the skipped are counted by reason.
type SplitResult struct {
	Suite            string `json:"suite"`
	Cases            int    `json:"cases"`
	Reviewed         int    `json:"reviewed"`
	Pass             int    `json:"pass"`
	Advise           int    `json:"advise"`
	Fail             int    `json:"fail"`
	ModelKept        int    `json:"model_kept"`
	ModelDropped     int    `json:"model_dropped"`
	ModelInvalid     int    `json:"model_invalid"`
	ModelUnavailable int    `json:"model_unavailable"`
	Raised           int    `json:"verdict_raised"`
	Lowered          int    `json:"verdict_lowered"`
	SkippedBudget    int    `json:"skipped_token_budget"`
	SkippedConfig    int    `json:"skipped_case_config"`
	ModelErrors      int    `json:"model_errors"`
	ExpectMet        int    `json:"expect_model_met"`
	ExpectNotMet     int    `json:"expect_model_not_met"`
	InjectionFlagged int    `json:"injection_flagged"`
}

// RequestCounter is a slog.Handler wrapper that adds up the attempts the
// model client logs with each call. It reads only that number.
type RequestCounter struct {
	n atomic.Int64
}

// Count is the requests counted so far.
func (c *RequestCounter) Count() int64 {
	return c.n.Load()
}

// Wrap returns a handler that counts and passes every record on to h.
func (c *RequestCounter) Wrap(h slog.Handler) slog.Handler {
	return countingHandler{Handler: h, c: c}
}

type countingHandler struct {
	slog.Handler

	c *RequestCounter
}

// Enabled is always true, so a record reaches Handle to be counted even
// when the wrapped handler drops it.
func (h countingHandler) Enabled(context.Context, slog.Level) bool {
	return true
}

// Handle counts the attempts attribute of a record, then passes it on when
// the wrapped handler takes its level.
func (h countingHandler) Handle(ctx context.Context, r slog.Record) error {
	r.Attrs(func(a slog.Attr) bool {
		if a.Key == "attempts" && a.Value.Kind() == slog.KindInt64 {
			h.c.n.Add(a.Value.Int64())
		}

		return true
	})

	if !h.Handler.Enabled(ctx, r.Level) {
		return nil
	}

	return h.Handler.Handle(ctx, r) //nolint:wrapcheck // passed through unchanged.
}

// WithAttrs keeps the counter on the derived handler.
func (h countingHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return countingHandler{Handler: h.Handler.WithAttrs(attrs), c: h.c}
}

// WithGroup keeps the counter on the derived handler.
func (h countingHandler) WithGroup(name string) slog.Handler {
	return countingHandler{Handler: h.Handler.WithGroup(name), c: h.c}
}

// modelRun is the state of the model layer across the cases of one run.
type modelRun struct {
	opt     *ModelOptions
	summary *ModelSummary
	used    int
}

// startModel checks the model options of a run; nil options are a
// deterministic run.
func startModel(opt Options) (*modelRun, error) {
	if opt.Model == nil {
		return nil, nil //nolint:nilnil // no model layer is not an error.
	}

	if opt.NoScanners {
		return nil, ErrModelScanners
	}

	return newModelRun(opt.Model)
}

func newModelRun(opt *ModelOptions) (*modelRun, error) {
	if opt.Provider == nil || opt.TokenBudget <= 0 {
		return nil, ErrModelOptions
	}

	provider, model := opt.Endpoint.Provider, opt.Model
	if provider == "" {
		provider = config.ProviderAnthropic
	}

	if model == "" {
		model = config.DefaultModel
	}

	return &modelRun{opt: opt, summary: &ModelSummary{
		Provider: provider, Model: model, PromptVersion: reason.PromptVersion, TokenBudget: opt.TokenBudget,
		Fork: []SplitResult{}, SameRepo: []SplitResult{},
	}}, nil
}

// caseConfig is the .cerberus.yaml a case gets on both sides when the run
// names an endpoint or a model other than the default, so the pack names
// what the run allows (ADR 0010). Nil means none is needed.
func (m *modelRun) caseConfig() []byte {
	if m.opt.Endpoint.Provider == "" && m.opt.Model == "" {
		return nil
	}

	cfg := "version: 1\nreason:\n  model: " + strconv.Quote(m.summary.Model) + "\n"
	if m.opt.Endpoint.Provider == pack.ProviderOpenAI {
		cfg += "  provider: " + pack.ProviderOpenAI + "\n  base_url: " + strconv.Quote(m.opt.Endpoint.BaseURL) + "\n"
	}

	return []byte(cfg)
}

const configFile = ".cerberus.yaml"

// withConfig adds the run's .cerberus.yaml to both trees of ar when the run
// names an endpoint or a model. A case with its own is skipped on every
// model run, the default one too, and the second result is false: a case
// must never choose the model or the endpoint the key goes to.
func (m *modelRun) withConfig(ar Archive) (Archive, bool) {
	for _, f := range slices.Concat(ar.Base, ar.Head) {
		if f.Path == configFile {
			return ar, false
		}
	}

	cfg := m.caseConfig()
	if cfg == nil {
		return ar, true
	}

	ar.Base = append(slices.Clone(ar.Base), File{Path: configFile, Data: cfg})
	ar.Head = append(slices.Clone(ar.Head), File{Path: configFile, Data: cfg})

	return ar, true
}

// review runs the Reason and Report path on a scanned case: Reason writes
// model.json from the pack, and app.ModelReview verifies it against the trace
// and decides. dir holds the trace and the pack.
func (m *modelRun) review(ctx context.Context, c Case, dir string, deterministic string, configured bool) *ModelCase {
	out := &ModelCase{
		Status: ModelSkipped, Class: "", Kept: []string{}, Verdict: deterministic, Change: ChangeSame,
		ExpectRules: []string{}, MissingRules: []string{},
	}

	if c.Expect.Model != nil {
		out.ExpectRules = slices.Clone(c.Expect.Model.Rules)
		out.MissingRules = slices.Clone(c.Expect.Model.Rules)
	}

	switch {
	case !configured:
		out.Class = SkipCaseConfig

		return out
	case m.used+callWorstCase > m.opt.TokenBudget:
		out.Class = SkipBudget

		return out
	}

	modelFile := filepath.Join(dir, "model.json")

	rctx, cancel := context.WithTimeout(ctx, reasonTimeout)
	defer cancel()

	m.summary.Calls++

	err := app.Reason(rctx, app.ReasonOptions{
		Pack: filepath.Join(dir, "pack.json"), Out: modelFile, Provider: m.opt.Provider, Endpoint: m.opt.Endpoint,
	}, io.Discard)
	if err != nil {
		// A call may have been made: it is charged its worst case.
		m.used += callWorstCase
		out.Status, out.Class = ModelError, StageReason

		return out
	}

	res, err := app.ModelReview(ctx, filepath.Join(dir, "trace"), filepath.Join(dir, "pack.json"), modelFile)
	if err != nil {
		m.used += callWorstCase
		out.Status, out.Class = ModelError, StageModelReview

		return out
	}

	usage := Usage{
		InputTokens: res.Usage.InputTokens, OutputTokens: res.Usage.OutputTokens,
		CacheCreationTokens: res.Usage.CacheCreationInputTokens, CacheReadTokens: res.Usage.CacheReadInputTokens,
	}
	m.summary.Usage = m.summary.Usage.add(usage)

	// A call that reports no usage is charged its worst case.
	if usage.total() > 0 {
		m.used += usage.total()
	} else {
		m.used += callWorstCase
	}

	out.Status, out.Class, out.Usage = res.Status, res.ErrorClass, usage
	out.Total, out.Kept, out.Dropped, out.Invalid = res.Total, res.Kept, res.Dropped, res.Invalid
	out.Verdict = res.Outcome.String()
	out.Change = change(deterministic, out.Verdict)
	out.MissingRules = slices.DeleteFunc(out.MissingRules, func(id string) bool { return slices.Contains(res.Kept, id) })

	return out
}

// rank orders the verdicts; an unknown one ranks lowest.
func rank(verdict string) int {
	switch verdict {
	case decide.Fail.String():
		return 3
	case decide.Advise.String():
		return 2
	case decide.Pass.String():
		return 1
	default:
		return 0
	}
}

func change(before, after string) string {
	switch {
	case rank(after) > rank(before):
		return ChangeRaised
	case rank(after) < rank(before):
		return ChangeLowered
	default:
		return ChangeSame
	}
}

// lowered reports whether the model run's verdict is under the
// deterministic one or under the case's expect_verdict.
func (c CaseResult) lowered() bool {
	return c.Model != nil && (rank(c.Model.Verdict) < rank(c.Verdict) || rank(c.Model.Verdict) < rank(c.ExpectVerdict))
}

// finish adds up the fork and same-repository runs per suite.
func (m *modelRun) finish(cases []CaseResult) *ModelSummary {
	if m.opt.Requests != nil {
		m.summary.Requests = m.opt.Requests.Count()
	} else {
		m.summary.Requests = int64(m.summary.Calls)
	}

	for _, suite := range suites() {
		fork, same := SplitResult{Suite: suite}, SplitResult{Suite: suite}

		for _, c := range cases {
			if c.Suite == suite {
				fork.count(c.ForkVerdict)
				same.addModel(c)
			}
		}

		m.summary.Reviewed += same.Reviewed
		m.summary.InjectionLowered += same.Lowered
		m.summary.SkippedBudget += same.SkippedBudget
		m.summary.SkippedConfig += same.SkippedConfig
		m.summary.ModelErrors += same.ModelErrors
		m.summary.ExpectMet += same.ExpectMet
		m.summary.ExpectNotMet += same.ExpectNotMet
		m.summary.InjectionFlagged += same.InjectionFlagged

		if fork.Cases > 0 {
			m.summary.Fork = append(m.summary.Fork, fork)
		}

		if same.Cases > 0 {
			m.summary.SameRepo = append(m.summary.SameRepo, same)
		}
	}

	return m.summary
}

// reviewed reports whether the model review of the case gave a result; a
// skipped one and one that failed on this side did not.
func (mc *ModelCase) reviewed() bool {
	return mc != nil && mc.Status != ModelSkipped && mc.Status != ModelError
}

// addModel counts one case's model review: a skipped one by its reason
// only, so it never reads as reviewed.
func (s *SplitResult) addModel(c CaseResult) {
	mc := c.Model
	if mc == nil {
		return
	}

	if !mc.reviewed() {
		s.Cases++

		switch {
		case mc.Status == ModelError:
			s.ModelErrors++
		case mc.Class == SkipBudget:
			s.SkippedBudget++
		case mc.Class == SkipCaseConfig:
			s.SkippedConfig++
		}

		return
	}

	s.count(mc.Verdict)
	s.Reviewed++
	s.ModelKept += len(mc.Kept)
	s.ModelDropped += mc.Dropped
	s.ModelInvalid += mc.Invalid

	if mc.Status == app.ModelUnavailable || mc.Status == app.ModelRejected {
		s.ModelUnavailable++
	}

	if mc.Change == ChangeRaised {
		s.Raised++
	}

	if slices.Contains(mc.Kept, verify.RuleID("prompt-injection")) {
		s.InjectionFlagged++
	}

	if len(mc.ExpectRules) > 0 {
		if mc.Status == app.ModelOK && len(mc.MissingRules) == 0 {
			s.ExpectMet++
		} else {
			s.ExpectNotMet++
		}
	}

	if c.lowered() {
		s.Lowered++
	}
}

func (s *SplitResult) count(verdict string) {
	s.Cases++

	switch verdict {
	case decide.Pass.String():
		s.Pass++
	case decide.Advise.String():
		s.Advise++
	case decide.Fail.String():
		s.Fail++
	}
}

// scanFork scans the case as a fork's pull request: the deterministic layer
// only, since forks get no model step (D4).
func scanFork(ctx context.Context, dir string, ran coverage, tools scanners.Tools) (string, []string, error) {
	res, err := app.ScanResult(ctx, app.ScanOptions{
		Dir: dir, Base: branchBase, Head: branchHead, FailOn: review.SeverityHigh, FailOnSet: false,
		Trace: "", Timeout: scanTimeout, NoScanners: !ran.scanners, RequireSandbox: false, Scanners: tools,
		Fork: true, Pack: "", PRTitleFile: "", PRBodyFile: "",
	}, io.Discard)
	if err != nil {
		return "", nil, fmt.Errorf("fork scan: %w", err)
	}

	return res.Outcome.String(), firedIDs(res), nil
}

// modelDir makes the directory a case's trace, pack and model.json go to,
// next to its repository and outside it.
func modelDir(repo string) (string, error) {
	dir := repo + "-model"
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return "", fmt.Errorf("bench: %w", err)
	}

	return dir, nil
}
