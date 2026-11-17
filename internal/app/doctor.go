package app

import (
	"context"
	"fmt"
	"io"
	"runtime"
	"strings"
	"time"

	"github.com/MarselOtska/cerberus/internal/gitrepo"
)

// doctorTimeout bounds the git calls doctor makes, which have no --timeout
// flag of their own.
const doctorTimeout = 30 * time.Second

// Doctor checks that a scan can run here and prints one line per check, "ok
// <name>: <detail>" or "fail <name>: <detail>". It returns an error when any
// check failed. Each later session adds the checks for what it brings.
func Doctor(ctx context.Context, dir string, stdout io.Writer) error {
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

	if _, err := gitrepo.Open(ctx, dir); err != nil {
		line(false, "repo", err.Error())
	} else {
		line(true, "repo", "inside a git repository")
	}

	if _, err := io.WriteString(stdout, b.String()); err != nil {
		return fmt.Errorf("doctor: %w", err)
	}

	if failed > 0 {
		return fmt.Errorf("doctor: %d checks failed", failed)
	}

	return nil
}
