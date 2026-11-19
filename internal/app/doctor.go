package app

import (
	"context"
	"fmt"
	"io"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/MarselOtska/cerberus/internal/gitrepo"
	"github.com/MarselOtska/cerberus/internal/scanners"
)

// doctorTimeout bounds the git calls doctor makes, which have no --timeout
// flag of their own.
const doctorTimeout = 30 * time.Second

// Doctor checks that a scan can run here and prints one line per check, "ok
// <name>: <detail>", "warn <name>: <detail>" or "fail <name>: <detail>". It
// returns an error when any check failed; a warning is not a failure. Each
// later session adds the checks for what it brings.
func Doctor(ctx context.Context, dir string, stdout io.Writer) error {
	return doctor(ctx, dir, scanners.Tools{}, stdout)
}

func doctor(ctx context.Context, dir string, tools scanners.Tools, stdout io.Writer) error {
	ctx, cancel := context.WithTimeout(ctx, doctorTimeout)
	defer cancel()

	var b strings.Builder

	failed := 0
	line := func(ok bool, name, detail string) {
		status := "ok"
		if !ok {
			status = "fail"
			failed++
		}

		b.WriteString(status + " " + name + ": " + detail + "\n")
	}

	line(true, "cerberus", Version())
	line(true, "go", runtime.Version())

	v, err := gitrepo.GitVersion(ctx)

	switch {
	case err != nil:
		line(false, "git", err.Error())
	case !v.Supported():
		line(false, "git", v.String()+" is older than the required 2.30")
	default:
		line(true, "git", v.String())
	}

	if repo, err := gitrepo.Open(ctx, dir); err != nil {
		line(false, "repo", err.Error())
	} else {
		line(true, "repo", "inside a git repository")

		// Without a root the scanners are still reported, only not their location.
		if root, err := repo.Root(ctx); err == nil {
			tools.RepoDir = root
		}
	}

	checks, mismatched := scannerChecks(ctx, tools)
	b.WriteString(checks)

	failed += mismatched

	if _, err := io.WriteString(stdout, b.String()); err != nil {
		return fmt.Errorf("doctor: %w", err)
	}

	if failed > 0 {
		return fmt.Errorf("doctor: %d checks failed", failed)
	}

	return nil
}

// scannerChecks reports the sandbox and the scanners, and how many checks failed.
// A missing scanner is a warning: a repository whose changes touch no workflow
// needs none, and a scan that does need one fails on its own. A scanner at another
// version than the pinned one is a failure, because its output is what the
// adapters were written against.
func scannerChecks(ctx context.Context, tools scanners.Tools) (string, int) {
	inspection, err := scanners.Inspect(ctx, tools)
	if err != nil {
		return "warn sandbox: scanners cannot run here\n", 0
	}

	var b strings.Builder

	isolation := inspection.Isolation
	if len(isolation.Degraded) == 0 {
		b.WriteString("ok sandbox: " + isolation.Backend + " abi " + strconv.Itoa(isolation.ABI) +
			", network and file system isolated\n")
	}

	for _, reason := range isolation.Degraded {
		b.WriteString("warn sandbox: " + reason + "\n")
	}

	failed := 0

	for _, tool := range inspection.Tools {
		switch {
		case tool.Missing():
			b.WriteString("warn " + tool.Name + ": " + tool.Problem + "\n")
		case tool.Problem != "":
			failed++

			b.WriteString("fail " + tool.Name + ": " + tool.Problem + "\n")
		case tool.Version != tool.Pinned:
			failed++

			b.WriteString("fail " + tool.Name + ": " + tool.Version + ", want " + tool.Pinned + "\n")
		default:
			b.WriteString("ok " + tool.Name + ": " + tool.Version + "\n")
		}
	}

	return b.String(), failed
}
