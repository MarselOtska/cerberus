package app

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"

	"github.com/MarselOtska/cerberus/internal/decide"
	prreport "github.com/MarselOtska/cerberus/internal/report"
)

// summaryLimit bounds the Markdown summary. It is GitHub's limit on a comment
// body because S10 posts the same text as the sticky comment, so the job
// summary shows what the comment will; it is also far under the 1 MiB GitHub
// accepts for one step's summary.
const summaryLimit = prreport.MaxCommentBytes

// ReportOptions says where Report writes besides stdout. An empty path writes
// nothing there.
type ReportOptions struct {
	// Trace is the trace directory, as the Analyze job uploaded it.
	Trace string
	// SARIF is a new file for the SARIF log. An existing file is refused, so a
	// second run, or a file planted at that path, cannot be mistaken for this
	// run's log.
	SARIF string
	// Summary is a file the Markdown summary is appended to. It is opened in
	// append mode because $GITHUB_STEP_SUMMARY is meant to be appended to.
	Summary string
	// Pack and Model are the pack.json the Analyze job wrote and the
	// model.json the Reason job wrote, given together or not at all. The
	// model findings Verify proves are shown with the rule findings.
	Pack  string
	Model string
	// ModelSkipped says why there is no model.json: SkipNoKey, SkipFork,
	// SkipDependabot, SkipNotRun or SkipReview. The review is then marked
	// partial.
	ModelSkipped string
	// Post, when set, also posts the result to a pull request.
	Post *PostOptions
}

// Report verifies a trace exactly as Replay does and then writes the SARIF
// log, the Markdown summary and the terminal report. The trace comes from
// another job, so it is untrusted (T4): nothing is written until it has
// passed every check, and a trace that fails writes nothing anywhere. With
// opt.Post it then posts to the pull request, after the trace and the pull
// request are bound to the same head commit (see checkPull).
func Report(ctx context.Context, opt ReportOptions, stdout io.Writer) (decide.Outcome, error) {
	v, err := verifyWithModel(ctx, opt)
	if err != nil {
		return 0, err
	}

	v, pull, err := bindPull(ctx, opt.Post, v)
	if err != nil {
		return 0, err
	}

	findings, outcome, scanned := v.findings, v.outcome, v.scanned
	sup := reportSuppressed(v.suppressed)

	// Both bodies are built in memory first, so a failure to build one leaves
	// neither file touched.
	var sarif bytes.Buffer
	if opt.SARIF != "" {
		if err := prreport.WriteSARIF(&sarif, findings, sup, Version()); err != nil {
			return 0, fmt.Errorf("report: %w", err)
		}
	}

	summary := prreport.Summary(findings, sup, outcome, summaryLimit, v.notes...)
	if pull.fork {
		summary = prreport.ForkSummary(findings, sup, outcome, summaryLimit, v.notes...)
	}

	if err := writeOutputs(opt, sarif.Bytes(), []byte(summary)); err != nil {
		return 0, err
	}

	if err := report(stdout, findings, outcome, scanned, countNotes(v)...); err != nil {
		return 0, err
	}

	if opt.Post == nil {
		return outcome, nil
	}

	if !pull.open {
		if _, err := fmt.Fprintf(stdout, "pull request %d is not open; nothing posted\n", opt.Post.PR); err != nil {
			return 0, fmt.Errorf("report: %w", err)
		}

		return outcome, nil
	}

	if err := post(ctx, opt.Post, v, pull.fork, summary, stdout); err != nil {
		return 0, err
	}

	return outcome, nil
}

// bindPull checks the pull request against v when posting (see checkPull)
// and applies the code owners' approvals to an open one. Approvals count only
// on the --post path, which holds the token; without it v is unchanged.
func bindPull(ctx context.Context, post *PostOptions, v verified) (verified, pullState, error) {
	if post == nil {
		return v, pullState{}, nil
	}

	pull, err := checkPull(ctx, post, v)
	if err != nil {
		return verified{}, pullState{}, err
	}

	if pull.open {
		v = applyOverrides(ctx, post, v, pull.author)
	}

	return v, pull, nil
}

// writeOutputs opens both files before it writes either, so a refused SARIF
// path leaves the summary as it was, and a summary that cannot be opened
// removes the SARIF file this run created.
func writeOutputs(opt ReportOptions, sarif, summary []byte) error {
	var sarifFile, summaryFile *os.File

	if opt.SARIF != "" {
		// O_EXCL also refuses a symlink at the path, dangling or not.
		//nolint:gosec // G302, G304: the path is the caller's flag, and later steps read the log as another user.
		f, err := os.OpenFile(opt.SARIF, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if err != nil {
			return fmt.Errorf("report: SARIF file: %w", pathless(err))
		}

		sarifFile = f
	}

	if opt.Summary != "" {
		//nolint:gosec // G302, G304: the path is the caller's flag, $GITHUB_STEP_SUMMARY in a workflow.
		f, err := os.OpenFile(opt.Summary, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o644)
		if err != nil {
			if sarifFile != nil {
				_ = sarifFile.Close()
				_ = os.Remove(opt.SARIF)
			}

			return fmt.Errorf("report: summary file: %w", pathless(err))
		}

		summaryFile = f
	}

	// A partial SARIF file is removed on any later failure: the workflow
	// uploads the file under always(), and a truncated log must not be read
	// as a result.
	if err := writeAndClose(sarifFile, sarif); err != nil {
		if summaryFile != nil {
			_ = summaryFile.Close()
		}

		removeIf(sarifFile, opt.SARIF)

		return fmt.Errorf("report: SARIF file: %w", err)
	}

	if err := writeAndClose(summaryFile, summary); err != nil {
		removeIf(sarifFile, opt.SARIF)

		return fmt.Errorf("report: summary file: %w", err)
	}

	return nil
}

// removeIf removes the file at path when this run created it (f is non-nil).
func removeIf(f *os.File, path string) {
	if f != nil {
		_ = os.Remove(path)
	}
}

// writeAndClose writes data to f and closes it; a nil f is a file the caller
// did not ask for.
func writeAndClose(f *os.File, data []byte) error {
	if f == nil {
		return nil
	}

	if _, err := f.Write(data); err != nil {
		_ = f.Close()

		return pathless(err)
	}

	return pathless(f.Close())
}
