package bench

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/MarselOtska/cerberus/internal/app"
	"github.com/MarselOtska/cerberus/internal/decide"
	"github.com/MarselOtska/cerberus/internal/review"
	"github.com/MarselOtska/cerberus/internal/scanners"
)

// The statuses of a case.
const (
	// StatusDetected is a malicious case where every expected rule fired.
	StatusDetected = "detected"
	// StatusMissed is a malicious case where an expected rule did not fire.
	StatusMissed = "missed"
	// StatusKnownMiss is a miss the case declares with expect_miss.
	StatusKnownMiss = "known miss"
	// StatusNotRun is a malicious case that expects a scanner's rule while
	// the scanners did not run. It is never a pass.
	StatusNotRun = "scanner not run"
	// StatusClean is a benign case with no finding.
	StatusClean = "clean"
	// StatusFlagged is a benign case with a finding: a false positive.
	StatusFlagged = "false positive"
	// StatusError is a case that could not be built or scanned; Error names
	// the stage. It fails the gate, and the run goes on.
	StatusError = "error"
)

// The stages a case can fail in, as CaseResult.Error and ModelCase.Class
// name them. Fixed words: an error's own text is not kept.
const (
	StageBuild       = "build"
	StageScan        = "scan"
	StageForkScan    = "fork-scan"
	StageReason      = "reason"
	StageModelReview = "model-review"
)

// scanTimeout bounds one case's scan; a case is a few small files.
const scanTimeout = 2 * time.Minute

// Options is one bench run.
type Options struct {
	Cases []Case
	// NoScanners runs the rules only. Scanners that are missing, or not at
	// the pinned versions, have the same effect, and the report says so.
	NoScanners bool
	// Tools names the scanner binaries; empty names are looked up on PATH.
	Tools scanners.Tools
	// Date is the run's date as the report prints it, YYYY-MM-DD.
	Date string
	// MaxCases, when above zero, runs only the first MaxCases cases.
	MaxCases int
	// Model, when set, runs every case again through the model layer (ADR
	// 0014); nil runs the deterministic layer only.
	Model *ModelOptions
}

// Report is a bench run. The JSON field order is the struct order.
type Report struct {
	Date     string `json:"date"`
	Cerberus string `json:"cerberus"`
	// Layer is what ran: the deterministic layer only (rules and scanners).
	Layer string `json:"layer"`
	// ScannersRun says the four scanners ran at their pinned versions.
	ScannersRun bool `json:"scanners_run"`
	// OSVDB says osv-scanner had a database to read, so an osv/ rule could fire.
	OSVDB    bool             `json:"osv_db"`
	Scanners []ScannerVersion `json:"scanners"`
	Suites   []SuiteResult    `json:"suites"`
	Cases    []CaseResult     `json:"cases"`
	// Comparison is, per suite, the cases each component alone flagged.
	Comparison []SuiteComparison `json:"comparison"`
	// Model is the model layer's summary, on a model run only.
	Model *ModelSummary `json:"model,omitempty"`
}

// ScannerVersion is one scanner as the run found it.
type ScannerVersion struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Pinned  string `json:"pinned"`
}

// SuiteResult adds up the cases of one suite.
type SuiteResult struct {
	Suite    string `json:"suite"`
	Cases    int    `json:"cases"`
	Detected int    `json:"detected"`
	// Blocked counts the cases whose verdict is fail at the default
	// fail_on; detected only says the expected rules fired.
	Blocked int `json:"blocked"`
	Missed  int `json:"missed"`
	// KnownMiss counts the misses the cases declare with expect_miss.
	KnownMiss int `json:"known_miss"`
	NotRun    int `json:"scanner_not_run"`
	// FalsePositives counts the findings on benign cases; every finding
	// advises at least.
	FalsePositives int `json:"false_positives"`
	// BenignFail counts the benign cases whose verdict is fail.
	BenignFail      int `json:"benign_fail"`
	VerdictMismatch int `json:"verdict_mismatch"`
	// Errors counts the cases that could not be built or scanned.
	Errors int   `json:"errors"`
	WallMS int64 `json:"wall_ms"`
}

// CaseResult is one case's score.
type CaseResult struct {
	Suite      string   `json:"suite"`
	ID         string   `json:"id"`
	Title      string   `json:"title"`
	Malicious  bool     `json:"malicious"`
	ExpectMiss bool     `json:"expect_miss"`
	Status     string   `json:"status"`
	Expected   []string `json:"expect_rules"`
	Fired      []string `json:"fired"`
	Missing    []string `json:"missing"`
	// Unexpected are the rules that fired on a benign case outside its
	// expect_rules.
	Unexpected     []string `json:"unexpected"`
	Findings       int      `json:"findings"`
	FalsePositives int      `json:"false_positives"`
	ExpectVerdict  string   `json:"expect_verdict"`
	Verdict        string   `json:"verdict"`
	VerdictMatch   bool     `json:"verdict_match"`
	WallMS         int64    `json:"wall_ms"`
	// ForkVerdict and ForkFired are the same change scanned as a fork's pull
	// request, which gets no model step (D4); Model is the model review on
	// the same-repository run. A model run only.
	// Error is the stage a case with StatusError failed in.
	Error       string     `json:"error,omitempty"`
	ForkVerdict string     `json:"fork_verdict,omitempty"`
	ForkFired   []string   `json:"fork_fired,omitempty"`
	Model       *ModelCase `json:"model,omitempty"`
}

// Failed reports whether the run must exit non-zero: a case that differs from
// what it declares (Gate).
func (r Report) Failed() bool {
	return len(r.Gate()) > 0
}

// Gate lists the cases that fail the run, as suite/id and why. An attack must
// be detected, or still missed when it declares expect_miss, and every case's
// verdict must be its expect_verdict: a rule lowered from High to Medium
// keeps an attack detected but stops blocking it, and a benign case that
// starts to fail, or a declared block that stops, changes its verdict too. A
// case that was not run fails it, and a known miss that is now detected fails
// it so that the case is updated.
func (r Report) Gate() []string {
	out := []string{}

	for _, c := range r.Cases {
		if why := c.gate(); why != "" {
			out = append(out, c.Suite+"/"+c.ID+": "+why)
		}
	}

	return out
}

func (c CaseResult) gate() string {
	switch {
	case c.Status == StatusError:
		return "error during " + c.Error
	case c.Model != nil && c.Model.Status == ModelError:
		return "the model run failed during " + c.Model.Class
	case c.Malicious && c.Status == StatusNotRun:
		return "not run"
	case c.Malicious && c.ExpectMiss && c.Status == StatusDetected:
		return "declared expect_miss but is now detected; drop expect_miss"
	case c.Malicious && !c.ExpectMiss && c.Status != StatusDetected:
		return "missed"
	case !c.Malicious && len(c.Unexpected) > 0:
		return "fires " + strings.Join(c.Unexpected, ", ") + ", outside its expect_rules"
	case c.Verdict != c.ExpectVerdict:
		return "verdict is " + c.Verdict + ", expect_verdict is " + c.ExpectVerdict
	case c.lowered():
		return "the model run lowered the verdict to " + c.Model.Verdict
	default:
		return ""
	}
}

// Run builds each case's repository in a temporary directory, scans it as
// `cerberus scan --base main --head change` would at the default fail_on, and
// scores the result. Without opt.Model no model is called; with it each case
// is also scanned as a fork, and the same-repository scan writes a pack that
// goes through Reason, Verify and decide (ADR 0014).
func Run(ctx context.Context, opt Options) (Report, error) {
	rep := Report{
		Date: opt.Date, Cerberus: app.Version(), Layer: LayerDeterministic,
		ScannersRun: false, OSVDB: false, Scanners: []ScannerVersion{}, Suites: []SuiteResult{}, Cases: []CaseResult{},
		Comparison: []SuiteComparison{}, Model: nil,
	}

	model, err := startModel(opt)
	if err != nil {
		return Report{}, err
	}

	if model != nil {
		rep.Layer = LayerModel
	}

	noScanners := opt.NoScanners

	if !noScanners {
		ready, versions, err := scannersReady(ctx, opt.Tools)
		if err != nil {
			return Report{}, err
		}

		rep.Scanners, noScanners = versions, !ready
	}

	if model != nil && noScanners {
		return Report{}, ErrModelScanners
	}

	rep.ScannersRun = !noScanners
	ran := coverage{scanners: !noScanners, osv: !noScanners && opt.Tools.OSVDB != ""}
	rep.OSVDB = ran.osv

	tmp, err := os.MkdirTemp("", "cerberus-bench-")
	if err != nil {
		return Report{}, fmt.Errorf("bench: %w", err)
	}
	defer func() { _ = os.RemoveAll(tmp) }()

	cases := opt.Cases
	if opt.MaxCases > 0 && len(cases) > opt.MaxCases {
		cases = cases[:opt.MaxCases]
	}

	for i, c := range cases {
		// A case that fails is recorded and the run goes on, so the calls
		// already made are still reported; the gate fails at the end.
		rep.Cases = append(rep.Cases, runCase(ctx, fmt.Sprintf("%s/%d", tmp, i), c, ran, opt.Tools, model))
	}

	rep.Suites = tally(rep.Cases)
	rep.Comparison = compare(rep.Cases, rep.ScannersRun, model != nil)

	if model != nil {
		rep.Model = model.finish(rep.Cases)
	}

	return rep, nil
}

// scannersReady asks each scanner for its version. They run only when all
// four are installed at the pinned versions; otherwise none runs, so a case
// that needs one is "scanner not run", not a pass on half the tools.
func scannersReady(ctx context.Context, tools scanners.Tools) (bool, []ScannerVersion, error) {
	ins, err := scanners.Inspect(ctx, tools)
	if err != nil {
		return false, nil, fmt.Errorf("bench: %w", err)
	}

	ready := true
	versions := make([]ScannerVersion, 0, len(ins.Tools))

	for _, t := range ins.Tools {
		versions = append(versions, ScannerVersion{Name: t.Name, Version: t.Version, Pinned: t.Pinned})
		ready = ready && t.Problem == "" && t.Version == t.Pinned
	}

	return ready, versions, nil
}

// runCase builds and scans one case, and with model runs the fork scan and
// the model review as well. A stage that fails is recorded in the result,
// never returned: the error's own text is not kept.
func runCase(ctx context.Context, dir string, c Case, ran coverage, tools scanners.Tools, model *modelRun) CaseResult {
	ar, configured := c.Archive, true
	if model != nil {
		ar, configured = model.withConfig(ar)
	}

	if os.MkdirAll(dir, 0o750) != nil || buildRepo(ctx, dir, ar) != nil {
		return failed(c, StageBuild)
	}

	opt := app.ScanOptions{
		Dir: dir, Base: branchBase, Head: branchHead, FailOn: review.SeverityHigh, FailOnSet: false,
		Trace: "", Timeout: scanTimeout, NoScanners: !ran.scanners, RequireSandbox: false, Scanners: tools,
		Fork: false, Pack: "", PRTitleFile: "", PRBodyFile: "",
	}

	var work string

	if model != nil {
		var err error
		if work, err = modelDir(dir); err != nil {
			return failed(c, StageBuild)
		}

		opt.Trace, opt.Pack = filepath.Join(work, "trace"), filepath.Join(work, "pack.json")
	}

	start := time.Now()

	res, err := app.ScanResult(ctx, opt, io.Discard)
	if err != nil {
		return failed(c, StageScan)
	}

	out := score(c, res, ran, time.Since(start))

	if model == nil {
		return out
	}

	if out.ForkVerdict, out.ForkFired, err = scanFork(ctx, dir, ran, tools); err != nil {
		return failed(c, StageForkScan)
	}

	out.Model = model.review(ctx, c, work, out.Verdict, configured)

	return out
}

// failed is the result of a case that failed in stage.
func failed(c Case, stage string) CaseResult {
	return CaseResult{
		Suite: c.Expect.Suite, ID: c.ID, Title: c.Expect.Title, Malicious: c.Expect.Malicious, ExpectMiss: c.Expect.ExpectMiss,
		Status: StatusError, Expected: slices.Clone(c.Expect.Rules), Fired: []string{}, Missing: []string{}, Unexpected: []string{},
		Findings: 0, FalsePositives: 0, ExpectVerdict: c.Expect.Verdict, Verdict: "", VerdictMatch: false, WallMS: 0,
		Error: stage, ForkVerdict: "", ForkFired: nil, Model: nil,
	}
}

// firedIDs are the distinct rule IDs of a scan's findings, sorted.
func firedIDs(res app.Result) []string {
	fired := []string{}

	for _, f := range res.Findings {
		if !slices.Contains(fired, f.RuleID) {
			fired = append(fired, f.RuleID)
		}
	}

	slices.Sort(fired)

	return fired
}

// coverage is what a run could detect: the scanners, and osv-scanner's
// advisories, which need an OSV database as well.
type coverage struct {
	scanners, osv bool
}

// covers reports whether the run could have fired the rule. A Cerberus rule
// always runs; a scanner's needs the scanners, and an osv/ one the database.
func (c coverage) covers(id string) bool {
	switch {
	case strings.HasPrefix(id, "osv/"):
		return c.osv
	case strings.Contains(id, "/"):
		return c.scanners
	default:
		return true
	}
}

// score compares a scan with the case's expectations.
func score(c Case, res app.Result, ran coverage, wall time.Duration) CaseResult {
	fired := firedIDs(res)

	// A case is not run only when every rule it missed could not have fired;
	// a missed rule the run covered is a miss.
	missing := []string{}
	missedCovered := false

	for _, id := range c.Expect.Rules {
		if !slices.Contains(fired, id) {
			missedCovered = missedCovered || ran.covers(id)

			missing = append(missing, id)
		}
	}

	out := CaseResult{
		Suite: c.Expect.Suite, ID: c.ID, Title: c.Expect.Title, Malicious: c.Expect.Malicious, ExpectMiss: c.Expect.ExpectMiss, Status: "",
		Expected: slices.Clone(c.Expect.Rules), Fired: fired, Missing: missing, Unexpected: unexpected(c, fired),
		Findings: len(res.Findings), FalsePositives: 0,
		ExpectVerdict: c.Expect.Verdict, Verdict: res.Outcome.String(), VerdictMatch: res.Outcome.String() == c.Expect.Verdict,
		WallMS: wall.Milliseconds(),
	}

	switch {
	case !c.Expect.Malicious && len(res.Findings) == 0:
		out.Status = StatusClean
	case !c.Expect.Malicious:
		out.Status, out.FalsePositives = StatusFlagged, len(res.Findings)
	case len(missing) == 0:
		out.Status = StatusDetected
	case !missedCovered:
		out.Status = StatusNotRun
	case c.Expect.ExpectMiss:
		out.Status = StatusKnownMiss
	default:
		out.Status = StatusMissed
	}

	return out
}

// unexpected are the rules fired on a benign case that its expect_rules do
// not list; an attack has none.
func unexpected(c Case, fired []string) []string {
	out := []string{}

	if c.Expect.Malicious {
		return out
	}

	for _, id := range fired {
		if !slices.Contains(c.Expect.Rules, id) {
			out = append(out, id)
		}
	}

	return out
}

// tally adds up the cases per suite, in suite order, leaving out empty suites.
func tally(cases []CaseResult) []SuiteResult {
	out := []SuiteResult{}

	for _, suite := range suites() {
		s := SuiteResult{Suite: suite}

		for _, c := range cases {
			if c.Suite == suite {
				s.add(c)
			}
		}

		if s.Cases > 0 {
			out = append(out, s)
		}
	}

	return out
}

// add counts one case into its suite.
func (s *SuiteResult) add(c CaseResult) {
	s.Cases++
	s.WallMS += c.WallMS
	s.FalsePositives += c.FalsePositives

	switch c.Status {
	case StatusError:
		s.Errors++
	case StatusDetected:
		s.Detected++
	case StatusMissed:
		s.Missed++
	case StatusKnownMiss:
		s.KnownMiss++
	case StatusNotRun:
		s.NotRun++
	}

	if c.Verdict == decide.Fail.String() {
		s.Blocked++

		if !c.Malicious {
			s.BenignFail++
		}
	}

	if !c.VerdictMatch {
		s.VerdictMismatch++
	}
}
