package scanners

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/MarselOtska/cerberus/internal/review"
	"github.com/MarselOtska/cerberus/internal/scanners/sandbox"
	"github.com/MarselOtska/cerberus/internal/scanners/sarif"
)

const (
	// zizmorRefused is zizmor's exit code when --strict-collection stops it on
	// a file it cannot parse. It prints no report then. The same exit also covers
	// a file it could not read, so the code alone proves nothing.
	zizmorRefused = 1

	// These are the lines zizmor 1.29.0 prints when it refuses a file.
	refusalFatal = "fatal: no audit was performed\n"
	refusalLoad  = "failed to load file://./"
	refusalCause = "\n\nCaused by:\n    0: "

	// canaryPath and canaryWorkflow are a file every working zizmor audits and
	// flags under canaryRule.
	canaryPath     = ".github/workflows/cerberus-canary.yml"
	canaryRule     = ruleDangerousTriggers
	canaryWorkflow = "on: pull_request_target\npermissions: {}\njobs:\n  canary:\n    name: canary\n" +
		"    runs-on: ubuntu-latest\n    steps:\n      - run: echo canary\n"
)

// isRefusal says whether zizmor refused one of files because of what the file
// holds. Everything else that exits the same way, such as a read the sandbox
// denied, is a scanner failure: a file nobody could read says nothing about the
// file. Stderr quotes the pull request, so it is only compared and never kept.
func isRefusal(res sandbox.Result, files []string) bool {
	if res.ExitCode != zizmorRefused || len(res.Stdout) != 0 {
		return false
	}

	_, rest, ok := strings.Cut(string(res.Stderr), refusalFatal)
	if !ok {
		return false
	}

	rest, ok = strings.CutPrefix(rest, refusalLoad)
	if !ok {
		return false
	}

	return slices.ContainsFunc(files, func(file string) bool { return refusedFor(rest, file) })
}

// refusedFor checks what follows "failed to load file://./" against one file.
func refusedFor(text, file string) bool {
	rest, ok := strings.CutPrefix(text, file)
	if !ok {
		return false
	}

	for _, kind := range []string{" as workflow", " as action"} {
		if cause, ok := strings.CutPrefix(rest, kind+refusalCause); ok {
			return isContentCause(cause)
		}
	}

	return false
}

// isContentCause accepts the causes the file's own bytes decide. Any other I/O
// error depends on the machine.
func isContentCause(cause string) bool {
	return strings.HasPrefix(cause, "invalid YAML syntax: ") ||
		strings.HasPrefix(cause, "input does not match expected validation schema\n") ||
		strings.HasPrefix(cause, "I/O error: stream did not contain valid UTF-8\n")
}

// canaryTree is a commit that holds only the canary.
type canaryTree struct{}

func (canaryTree) File(review.Untrusted) (review.Untrusted, bool) {
	return review.NewUntrusted(canaryWorkflow), true
}

// verifyCanary audits the canary through the same sandbox and flags as the real
// files. A zizmor that fails on everything would otherwise pass for one that
// refused every file.
func (s session) verifyCanary(ctx context.Context, bin string) error {
	if _, err := materialize(s.dir, canaryTree{}, []string{canaryPath}); err != nil {
		return err
	}

	res, err := s.exec(ctx, bin, zizmorArgs([]string{canaryPath}))
	if err != nil {
		return fmt.Errorf("%s: canary: %w", nameZizmor, err)
	}

	results, err := readZizmor(res)
	if err != nil {
		return fmt.Errorf("canary: %w", err)
	}

	if !slices.ContainsFunc(results, func(r sarif.Result) bool { return r.RuleID == canaryRule }) {
		return fmt.Errorf("%s: canary: %w", nameZizmor, ErrScannerFailed)
	}

	return nil
}
