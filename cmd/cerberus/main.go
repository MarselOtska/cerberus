// Command cerberus is the security gate for agent-era repositories.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/MarselOtska/cerberus/internal/app"
	"github.com/MarselOtska/cerberus/internal/config"
	"github.com/MarselOtska/cerberus/internal/scanners"
	"github.com/MarselOtska/cerberus/internal/scanners/sandbox"
)

// The exit codes are a stable contract: CI keys on them.
const (
	exitOK      = 0
	exitBlocked = 1
	exitUsage   = 2
	exitError   = 2
)

const usageText = `usage:
  cerberus version
  cerberus scan [--base main] [--head HEAD] [--fail-on high|medium|low|none]
                [--trace DIR] [--timeout 2m] [--dir .] [--no-scanners] [--require-sandbox]
                [--osv-db DIR]
  cerberus replay DIR
  cerberus report [--sarif FILE] [--summary FILE] DIR
  cerberus doctor [--dir .] [--osv-db DIR]

exit codes: 0 no blocking findings, 1 findings blocked the change, 2 error
`

func main() {
	// The sandbox re-executes this binary to apply its limits; that run must
	// not reach the command line parser.
	sandbox.HelperMain()

	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run holds everything main would do so tests can call it without a process.
func run(args []string, stdout, stderr io.Writer) int {
	// An interrupt cancels the scan, which kills git and exits 2, instead of
	// leaving git processes behind.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if len(args) == 0 {
		return usage(stderr)
	}

	switch args[0] {
	case "version":
		if len(args) != 1 {
			return usage(stderr)
		}

		_, _ = fmt.Fprintln(stdout, "cerberus", app.Version())

		return exitOK
	case "help", "-h", "-help", "--help":
		_, _ = io.WriteString(stdout, usageText)

		return exitOK
	case "scan":
		return scan(ctx, args[1:], stdout, stderr)
	case "replay":
		return replay(ctx, args[1:], stdout, stderr)
	case "report":
		return reportCmd(ctx, args[1:], stdout, stderr)
	case "doctor":
		return doctor(ctx, args[1:], stdout, stderr)
	default:
		return usage(stderr)
	}
}

func scan(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("scan", stderr)
	base := fs.String("base", "main", "the ref the change merges into")
	head := fs.String("head", "HEAD", "the ref holding the change")
	failOn := fs.String("fail-on", "high", "lowest severity that fails: high, medium, low or none; overrides fail_on in the base branch's .cerberus.yaml")
	trace := fs.String("trace", "", "write every stage to this new or empty directory")
	timeout := fs.Duration("timeout", 2*time.Minute, "give up after this long")
	dir := fs.String("dir", ".", "a directory inside the repository")
	noScanners := fs.Bool("no-scanners", false, "skip zizmor, actionlint, gitleaks and osv-scanner; the change gets the rules only")
	requireSandbox := fs.Bool("require-sandbox", false, "exit 2 unless the scanner sandbox has full isolation here")
	osvDB := osvDBFlag(fs)

	if code, ok := parse(fs, args); !ok {
		return code
	}

	if fs.NArg() != 0 || *timeout <= 0 {
		return usage(stderr)
	}

	sev, err := config.ParseFailOn(*failOn)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "cerberus: --fail-on", err)

		return usage(stderr)
	}

	// A --fail-on on the command line wins over the base branch's config; the
	// flag's default does not, or no config could ever set fail_on.
	failOnSet := false

	fs.Visit(func(f *flag.Flag) { failOnSet = failOnSet || f.Name == "fail-on" })

	outcome, err := app.Scan(ctx, app.ScanOptions{
		Dir: *dir, Base: *base, Head: *head, FailOn: sev, FailOnSet: failOnSet, Trace: *trace, Timeout: *timeout,
		NoScanners: *noScanners, RequireSandbox: *requireSandbox, Scanners: scanners.Tools{OSVDB: *osvDB},
	}, stdout)

	return exit(outcome.Blocks(), err, stderr)
}

func replay(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("replay", stderr)

	if code, ok := parse(fs, args); !ok {
		return code
	}

	if fs.NArg() != 1 {
		return usage(stderr)
	}

	outcome, err := app.Replay(ctx, fs.Arg(0), stdout)

	return exit(outcome.Blocks(), err, stderr)
}

// reportCmd is replay for a trace from another job: it verifies the trace the
// same way, then also writes the SARIF log and the job summary.
func reportCmd(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("report", stderr)
	sarif := fs.String("sarif", "", "write the SARIF log to this new file")
	summary := fs.String("summary", "", "append the Markdown summary to this file, such as $GITHUB_STEP_SUMMARY")

	if code, ok := parse(fs, args); !ok {
		return code
	}

	if fs.NArg() != 1 {
		return usage(stderr)
	}

	outcome, err := app.Report(ctx, app.ReportOptions{Trace: fs.Arg(0), SARIF: *sarif, Summary: *summary}, stdout)

	return exit(outcome.Blocks(), err, stderr)
}

func doctor(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("doctor", stderr)
	dir := fs.String("dir", ".", "a directory inside the repository")
	osvDB := osvDBFlag(fs)

	if code, ok := parse(fs, args); !ok {
		return code
	}

	if fs.NArg() != 0 {
		return usage(stderr)
	}

	if err := app.Doctor(ctx, *dir, scanners.Tools{OSVDB: *osvDB}, stdout); err != nil {
		_, _ = fmt.Fprintln(stderr, "cerberus:", err)

		return exitError
	}

	return exitOK
}

// osvDBFlag is the OSV database directory. Cerberus never downloads one: CI
// does, and without one the dependency check is skipped with a note.
func osvDBFlag(fs *flag.FlagSet) *string {
	return fs.String("osv-db", "", "the offline OSV database directory osv-scanner reads; without it dependencies are not checked")
}

func newFlagSet(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { _, _ = io.WriteString(stderr, usageText) }

	return fs
}

// parse reports false with the exit code when the flags did not parse. The
// flag package has already printed the error and the usage; -h is a request,
// not a mistake, so it exits 0.
func parse(fs *flag.FlagSet, args []string) (int, bool) {
	err := fs.Parse(args)
	if err == nil {
		return exitOK, true
	}

	if errors.Is(err, flag.ErrHelp) {
		return exitOK, false
	}

	return exitUsage, false
}

// exit maps a review to the exit-code contract. An error wins over any
// outcome: the review did not finish, so its verdict means nothing.
func exit(blocks bool, err error, stderr io.Writer) int {
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "cerberus:", err)

		return exitError
	}

	if blocks {
		return exitBlocked
	}

	return exitOK
}

func usage(stderr io.Writer) int {
	_, _ = io.WriteString(stderr, usageText)

	return exitUsage
}
