package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/MarselOtska/cerberus/internal/classify"
	"github.com/MarselOtska/cerberus/internal/decide"
	"github.com/MarselOtska/cerberus/internal/pack"
	"github.com/MarselOtska/cerberus/internal/review"
	"github.com/MarselOtska/cerberus/internal/verify"
)

// Why the model review did not run, as --model-skipped names it. The set is
// closed: each has its own fixed sentence in the summary (D6).
const (
	SkipNoKey      = "no-key"
	SkipFork       = "fork"
	SkipDependabot = "dependabot"
	SkipNotRun     = "not-run"
	// SkipReview is a run started by a pull request review: it re-checks
	// the deterministic rules and the code owner approvals, and the model,
	// which the review did not change, is not asked again.
	SkipReview = "review"
)

// ErrModelFlags means the model flags do not fit together: --pack and
// --model come as a pair, and --model-skipped, one of the closed set, comes
// without them.
var ErrModelFlags = errors.New("--pack and --model go together, and --model-skipped (no-key, fork, dependabot, not-run or review) goes without them")

// The fixed sentences a partial review carries. They never name a model, a
// path or anything the pull request wrote.
const (
	noteNoKey      = "The model review did not run: no API key is set."
	noteFork       = "The model review did not run: fork pull requests get no model review."
	noteDependabot = "The model review did not run: Dependabot pull requests get no API key."
	noteNotRun     = "The model review did not run; this review covers the deterministic rules only."
	noteReview     = "The model review did not run: a pull request review re-checks the deterministic rules only; the next push runs the model again."
	// noteRejected: pack.json or model.json was missing, could not be read,
	// failed its strict decode, or names another commit than the trace.
	noteRejected = "The model output was rejected and not used; this review covers the deterministic rules only."
)

// modelReview is what the model review adds to a report: the findings that
// survived Verify and the notes that say what happened to the rest.
type modelReview struct {
	findings []review.Finding
	notes    []string
	// asked is true when any model flag was given, so the summary says
	// something about the model and shows the risk score.
	asked bool
	// missing is true when a model review was expected but gave no
	// verified result: it failed, was rejected, or was not run for this
	// commit (a review or not-run run). A pull request can make the model
	// refuse or break its output, so those count. No key, a fork and a
	// Dependabot pull request never get a model review, so theirs is not
	// missing.
	missing bool
	// The counts CerberusBench reads (ModelReview): status is one of
	// ModelOK, ModelUnavailable or ModelRejected when a model.json was
	// given, with the error class of an unavailable one.
	status, class           string
	total, dropped, invalid int
	usage                   verify.Usage
}

// ModelSkipValid reports whether s is one of the --model-skipped reasons.
func ModelSkipValid(s string) bool {
	return s == SkipNoKey || s == SkipFork || s == SkipDependabot || s == SkipNotRun || s == SkipReview
}

// reviewModel reads pack.json and model.json, which come from other jobs and
// so are untrusted (T4), and keeps the model findings Verify can prove for
// the trace's commits. Model flags that do not fit together are an error. A
// model input that cannot be read, fails its decode or names other commits
// is rejected whole: the review is partial and covers the rules only, as a
// broken model review must never cost the deterministic one (D6).
func reviewModel(opt ReportOptions, v verified) (modelReview, error) {
	switch {
	case opt.ModelSkipped != "":
		if !ModelSkipValid(opt.ModelSkipped) || opt.Pack != "" || opt.Model != "" {
			return modelReview{}, fmt.Errorf("report: %w", ErrModelFlags)
		}

		missing := opt.ModelSkipped == SkipReview || opt.ModelSkipped == SkipNotRun

		return modelReview{findings: nil, notes: []string{skipNote(opt.ModelSkipped)}, asked: true, missing: missing}, nil
	case opt.Pack == "" && opt.Model == "":
		return modelReview{}, nil
	case opt.Pack == "" || opt.Model == "":
		return modelReview{}, fmt.Errorf("report: %w", ErrModelFlags)
	}

	out, res, err := readModel(opt, v)
	if err != nil {
		// The error names only Cerberus's own checks, but which one failed
		// changes nothing the reader can act on, so the note is fixed.
		//nolint:nilerr // a rejected model input is a partial review, not an error (D6).
		return modelReview{findings: nil, notes: []string{noteRejected}, asked: true, missing: true, status: ModelRejected}, nil
	}

	counts := modelReview{
		findings: nil, notes: nil, asked: true, missing: true, status: ModelUnavailable, class: out.ErrorClass,
		total: out.Total, dropped: len(out.Dropped), invalid: res.DroppedInvalid, usage: res.Usage,
	}

	if out.Status != verify.StatusOK {
		// The class is one of verify.ErrorClasses, checked by DecodeResult.
		counts.notes = []string{"The model review failed (" + out.ErrorClass + "); this review covers the deterministic rules only."}

		return counts, nil
	}

	counts.findings, counts.notes, counts.missing, counts.status = out.Findings, []string{modelCounts(out, res.DroppedInvalid)}, false, ModelOK

	return counts, nil
}

// readModel reads, decodes and verifies pack.json and model.json, and
// returns what Verify kept and model.json as decoded, which holds how many
// findings Reason dropped as invalid and the tokens the call used.
func readModel(opt ReportOptions, v verified) (verify.Outcome, verify.Result, error) {
	packData, err := readHostile(opt.Pack, pack.MaxInput)
	if err != nil {
		return verify.Outcome{}, verify.Result{}, fmt.Errorf("pack: %w", err)
	}

	p, err := pack.Decode(bytes.NewReader(packData))
	if err != nil {
		return verify.Outcome{}, verify.Result{}, fmt.Errorf("pack: %w", err)
	}

	modelData, err := readHostile(opt.Model, verify.MaxResult)
	if err != nil {
		return verify.Outcome{}, verify.Result{}, fmt.Errorf("model result: %w", err)
	}

	res, err := verify.DecodeResult(modelData)
	if err != nil {
		return verify.Outcome{}, verify.Result{}, fmt.Errorf("model result: %w", err)
	}

	out, err := verify.Verify(verify.Input{
		Result: res, Pack: p, Head: v.head, Base: v.base, Changed: v.changed, Deterministic: v.findings,
	})
	if err != nil {
		return verify.Outcome{}, verify.Result{}, fmt.Errorf("verify: %w", err)
	}

	return out, res, nil
}

// verifyWithModel verifies the trace and then adds the model review. A bad
// trace or model flags that do not fit write nothing; a bad model input
// leaves a partial review of the rules.
func verifyWithModel(ctx context.Context, opt ReportOptions) (verified, error) {
	v, err := verifyTrace(ctx, opt.Trace)
	if err != nil {
		return verified{}, err
	}

	return addModel(opt, v)
}

// addModel adds the model review to v. Shown: the rule findings, then the
// model's. A model finding raises a pass to advise and never fails a change
// (ADR 0005); a model review that did not run leaves the outcome to the
// rules.
func addModel(opt ReportOptions, v verified) (verified, error) {
	model, err := reviewModel(opt, v)
	if err != nil {
		return verified{}, err
	}

	return withModel(v, model), nil
}

// withModel is addModel once the model review is read.
func withModel(v verified, model modelReview) verified {
	v.outcome = decide.WithModel(v.findings, model.findings, v.failOn)
	v.findings = slices.Concat(v.findings, model.findings)
	v.model = model.findings
	v.modelMissing = model.missing

	if model.asked {
		v.notes = slices.Concat(model.notes, []string{riskNote(v.findings)})
	}

	return v
}

func skipNote(reason string) string {
	switch reason {
	case SkipNoKey:
		return noteNoKey
	case SkipFork:
		return noteFork
	case SkipDependabot:
		return noteDependabot
	case SkipReview:
		return noteReview
	default:
		return noteNotRun
	}
}

// modelCounts is the line that says how many model findings were shown and
// why the rest were dropped. Every number is Cerberus's own count.
func modelCounts(out verify.Outcome, invalid int) string {
	line := "Model review: " + strconv.Itoa(out.Total) + " findings, " + strconv.Itoa(len(out.Findings)) +
		" shown, " + strconv.Itoa(len(out.Dropped)) + " dropped"

	var reasons []string

	for _, r := range verify.Reasons() {
		n := 0

		for _, d := range out.Dropped {
			if d.Reason == r {
				n++
			}
		}

		if n > 0 {
			reasons = append(reasons, r.String()+" "+strconv.Itoa(n))
		}
	}

	if len(reasons) > 0 {
		line += " (reasons: " + strings.Join(reasons, ", ") + ")"
	}

	line += "."

	if invalid > 0 {
		line += " The Reason job also dropped " + strconv.Itoa(invalid) + " that did not fit the schema."
	}

	return line
}

// riskNote is the risk score of the findings shown, with agent-instruction
// and workflow files weighing double.
func riskNote(findings []review.Finding) string {
	doubled := func(f review.Finding) bool {
		k := classify.Of(f.Path)

		return k == classify.KindAgentInstructions || k == classify.KindWorkflow
	}

	return "Risk score: " + strconv.Itoa(decide.Risk(findings, doubled)) + " of " + strconv.Itoa(decide.MaxRisk) + "."
}

// errNotRegular is a model-review input that is not a regular file.
var errNotRegular = errors.New("not a regular file")

// errTooLarge is a model-review input over its cap.
var errTooLarge = errors.New("file too large")

// readHostile reads a file another job wrote: a regular file, not a symlink,
// at most limit bytes. O_NOFOLLOW refuses a symlink at the path and
// O_NONBLOCK keeps a FIFO from blocking the open.
func readHostile(path string, limit int64) ([]byte, error) {
	//nolint:gosec // G304: the path is the caller's flag.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, pathless(err)
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return nil, pathless(err)
	}

	if !info.Mode().IsRegular() {
		return nil, errNotRegular
	}

	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, pathless(err)
	}

	if int64(len(data)) > limit {
		return nil, errTooLarge
	}

	return data, nil
}
