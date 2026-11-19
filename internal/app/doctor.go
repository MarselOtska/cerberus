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

// maxDatabaseAge is how old the OSV database may be before doctor warns. CI
// downloads it before each run, so a week means the download stopped.
const maxDatabaseAge = 7 * 24 * time.Hour

// Doctor checks that a scan can run here and prints one line per check, "ok
// <name>: <detail>", "warn <name>: <detail>" or "fail <name>: <detail>". It
// returns an error when any check failed; a warning is not a failure. Each
// later session adds the checks for what it brings. tools names the scanners
// and the OSV database a scan would use.
func Doctor(ctx context.Context, dir string, tools scanners.Tools, stdout io.Writer) error {
	return doctor(ctx, dir, tools, time.Now(), stdout)
}

// doctor takes the time the database's age is measured against, for the tests.
func doctor(ctx context.Context, dir string, tools scanners.Tools, now time.Time, stdout io.Writer) error {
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

	checks, mismatched := scannerChecks(ctx, tools, now)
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
func scannerChecks(ctx context.Context, tools scanners.Tools, now time.Time) (string, int) {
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

	db, dbFailed := databaseChecks(inspection.Database, now)
	b.WriteString(db)

	return b.String(), failed + dbFailed
}

// databaseChecks reports the OSV database. One that is not configured only
// skips the dependency check, as a scan notes, so it warns; so do a partial or
// stale one, since a scan stops only when it needs the missing data. One a scan
// would stop on fails. The directory is the user's own
// setting, quoted so a control byte in it cannot reach the terminal raw.
func databaseChecks(db scanners.Database, now time.Time) (string, int) {
	const name = "osv-db: "

	switch {
	case db.Unusable():
		return "fail " + name + db.Problem + "\n", 1
	case db.Problem != "":
		return "warn " + name + db.Problem + ", dependencies are not checked (--osv-db)\n", 0
	}

	var b strings.Builder

	if len(db.Missing) > 0 {
		b.WriteString("warn " + name + "no data for " + strings.Join(db.Missing, ", ") + "\n")
	}

	if len(db.Ecosystems) == 0 {
		return b.String(), 0
	}

	age := now.Sub(db.Updated)
	detail := strconv.Quote(db.Dir) + ", updated " + strconv.Itoa(int(age/(24*time.Hour))) + " days ago"

	if age > maxDatabaseAge {
		b.WriteString("warn " + name + detail + ", older than 7 days\n")
	} else {
		b.WriteString("ok " + name + detail + "\n")
	}

	return b.String(), 0
}
