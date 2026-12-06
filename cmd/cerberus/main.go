// Command cerberus is the security gate for agent-era repositories.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/MarselOtska/cerberus/bench"
	"github.com/MarselOtska/cerberus/internal/app"
	"github.com/MarselOtska/cerberus/internal/config"
	"github.com/MarselOtska/cerberus/internal/decide"
	"github.com/MarselOtska/cerberus/internal/forge/github"
	"github.com/MarselOtska/cerberus/internal/pack"
	"github.com/MarselOtska/cerberus/internal/reason"
	"github.com/MarselOtska/cerberus/internal/rules"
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
  cerberus version | --version
  cerberus scan [--base main] [--head HEAD] [--fail-on high|medium|low|none]
                [--trace DIR] [--timeout 2m] [--dir .] [--no-scanners] [--require-sandbox]
                [--osv-db DIR] [--fork]
                [--pack FILE [--pr-title-file FILE] [--pr-body-file FILE]]
  cerberus reason [--provider anthropic|openai] [--base-url URL] --pack FILE --out FILE
  cerberus replay DIR
  cerberus report [--sarif FILE] [--summary FILE]
                  [--pack FILE --model FILE | --model-skipped no-key|fork|dependabot|not-run|review]
                  [--post --pr N --head-sha SHA [--head-repo OWNER/NAME]
                   [--bot LOGIN] [--check-name NAME]] DIR
  cerberus doctor [--dir .] [--osv-db DIR]
  cerberus explain [RULE-ID]
  cerberus bench [--cases bench/cases] [--json FILE] [--md FILE] [--no-scanners] [--osv-db DIR]
                 [--max-cases N] [--model [--provider anthropic|openai] [--base-url URL]
                  [--model-name NAME] [--token-budget N]]

exit codes: 0 no blocking findings, 1 findings blocked the change, 2 error
bench exits 1 when an attack was missed or not run, or a benign case failed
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
	case "version", "--version", "-version":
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
	case "reason":
		return reasonCmd(ctx, args[1:], stdout, stderr)
	case "replay":
		return replay(ctx, args[1:], stdout, stderr)
	case "report":
		return reportCmd(ctx, args[1:], stdout, stderr)
	case "doctor":
		return doctor(ctx, args[1:], stdout, stderr)
	case "explain":
		return explain(args[1:], stdout, stderr)
	case "bench":
		return benchCmd(ctx, args[1:], stdout, stderr)
	default:
		return usage(stderr)
	}
}

// explain prints the page of one rule, built into the binary, or with no ID
// lists every rule ID and its stage. An ID with no page exits 2; the ID is
// not echoed, only the fixed message.
func explain(args []string, stdout, stderr io.Writer) int {
	switch len(args) {
	case 0:
		for _, id := range rules.IDs() {
			stage := "stable"
			if decide.Experimental(id) {
				stage = "experimental"
			}

			_, _ = fmt.Fprintf(stdout, "%-7s  %s\n", id, stage)
		}

		return exitOK
	case 1:
		page, ok := rules.Explain(args[0])
		if !ok {
			_, _ = fmt.Fprintln(stderr, "cerberus: explain: unknown rule ID; run cerberus explain for the list")

			return exitUsage
		}

		_, _ = io.WriteString(stdout, page)

		return exitOK
	default:
		return usage(stderr)
	}
}

// benchCmd runs CerberusBench over the cases directory with the
// deterministic layer only, prints the tables, and with --json and --md
// writes the results (ADR 0013). It exits 1 when an attack was missed or
// could not run for want of a scanner, or a benign case failed.
func benchCmd(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("bench", stderr)
	casesDir := fs.String("cases", "bench/cases", "the directory of <suite>/<id>/ cases")
	jsonOut := fs.String("json", "", "write the results as JSON to this file, such as bench/results/deterministic.json")
	mdOut := fs.String("md", "", "replace the tables between the bench markers of this file, such as bench/RESULTS.md; a model run replaces the bench:model markers")
	noScanners := fs.Bool("no-scanners", false, "run the rules only; a case that needs a scanner is reported as not run")
	osvDB := osvDBFlag(fs)
	maxCases := fs.Int("max-cases", 0, "run only the first N cases; 0 runs all")
	model := fs.Bool("model", false, "also run each case as a fork (no model) and through the model review as a same-repository change; reads ANTHROPIC_API_KEY, or OPENAI_API_KEY for provider openai")
	provider := fs.String("provider", "anthropic", "with --model: anthropic, or openai with --base-url and --model-name, as for cerberus reason")
	baseURL := fs.String("base-url", "", "with --model --provider openai: the OpenAI-compatible server, https, or http to localhost, 127.0.0.1 or ::1")
	modelName := fs.String("model-name", "", "with --model: the model each case's .cerberus.yaml names; required for provider openai")
	budget := fs.Int("token-budget", bench.DefaultTokenBudget, "with --model: no model call starts once the tokens used and one call's worst case would pass this")

	if code, ok := parse(fs, args); !ok {
		return code
	}

	if fs.NArg() != 0 || *maxCases < 0 || *budget <= 0 {
		return usage(stderr)
	}

	var modelOpt *bench.ModelOptions

	if *model {
		var code int
		if modelOpt, code = benchModel(*provider, *baseURL, *modelName, *budget, stderr); modelOpt == nil {
			return code
		}
	}

	cases, err := bench.LoadCases(*casesDir)
	if err != nil {
		return exit(false, err, stderr)
	}

	rep, err := bench.Run(ctx, bench.Options{
		Cases: cases, NoScanners: *noScanners, Tools: scanners.Tools{OSVDB: *osvDB}, Date: time.Now().UTC().Format(time.DateOnly),
		MaxCases: *maxCases, Model: modelOpt,
	})
	if err != nil {
		return exit(false, err, stderr)
	}

	md, region := bench.Markdown(rep), bench.RegionMain
	if rep.Model != nil {
		md, region = bench.ModelMarkdown(rep), bench.RegionModel
	}

	if err := writeBench(rep, md, region, *jsonOut, *mdOut); err != nil {
		return exit(false, err, stderr)
	}

	if _, err := io.WriteString(stdout, md); err != nil {
		return exit(false, err, stderr)
	}

	return exit(rep.Failed(), nil, stderr)
}

// errBenchKey is the fixed message of a model run with no key to send.
var errBenchKey = errors.New("bench: --model needs ANTHROPIC_API_KEY, or OPENAI_API_KEY for --provider openai with a --base-url off this machine")

// benchModel checks the model flags and reads the key before any case runs,
// as cerberus reason does (ADR 0010). It returns nil and the exit code when
// the flags do not fit or the key is missing.
func benchModel(provider, baseURL, modelName string, budget int, stderr io.Writer) (*bench.ModelOptions, int) {
	endpoint, err := app.ParseEndpoint(provider, baseURL)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "cerberus: bench:", err)

		return nil, exitUsage
	}

	if (endpoint.Provider == pack.ProviderOpenAI && modelName == "") || (modelName != "" && !pack.ValidModelFor(endpoint.Provider, modelName)) {
		_, _ = fmt.Fprintln(stderr, "cerberus: bench: --model-name must name a model of the provider; provider openai needs one")

		return nil, exitUsage
	}

	key, err := modelKey(endpoint.Provider, endpoint.BaseURL)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "cerberus:", errBenchKey)

		return nil, exitError
	}

	// The bench scans the cases in this process, which now holds the key
	// (ADR 0014): the key is kept in the closure below and taken out of the
	// environment, so git and the scanners never inherit it.
	if err := config.UnsetModelKeys(); err != nil {
		_, _ = fmt.Fprintln(stderr, "cerberus: bench:", err)

		return nil, exitError
	}

	requests := &bench.RequestCounter{}
	log := slog.New(requests.Wrap(slog.NewTextHandler(stderr, nil)))

	return &bench.ModelOptions{
		Provider: func(t app.Target) (reason.Provider, error) { return providerWithKey(t, key, log) },
		Endpoint: endpoint, Model: modelName, TokenBudget: budget, Requests: requests,
	}, exitOK
}

// writeBench writes the JSON results and the Markdown tables where asked.
func writeBench(rep bench.Report, md, region, jsonOut, mdOut string) error {
	if mdOut != "" {
		doc, err := os.ReadFile(mdOut) //nolint:gosec // G304: the file the user named with --md.
		if err != nil {
			return fmt.Errorf("bench: %w", err)
		}

		out, err := bench.ReplaceMarked(doc, region, md)
		if err != nil {
			return fmt.Errorf("bench: %w", err)
		}

		if err := os.WriteFile(mdOut, out, 0o600); err != nil { //nolint:gosec // G703: the file the user named with --md.
			return fmt.Errorf("bench: %w", err)
		}
	}

	if jsonOut != "" {
		data, err := json.MarshalIndent(rep, "", "  ")
		if err != nil {
			return fmt.Errorf("bench: %w", err)
		}

		if err := os.WriteFile(jsonOut, append(data, '\n'), 0o600); err != nil {
			return fmt.Errorf("bench: %w", err)
		}
	}

	return nil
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
	fork := fs.Bool("fork", false, "the change comes from a fork; the trace records it, and the poster checks it against the pull request")
	osvDB := osvDBFlag(fs)
	packFile := fs.String("pack", "", "write pack.json, the masked context the Reason job sends the model, to this new file")
	titleFile := fs.String("pr-title-file", "", "the pull request's title, for the pack")
	bodyFile := fs.String("pr-body-file", "", "the pull request's body, for the pack")

	if code, ok := parse(fs, args); !ok {
		return code
	}

	if fs.NArg() != 0 || *timeout <= 0 {
		return usage(stderr)
	}

	// The title and body go only into the pack; without --pack they would be
	// read for nothing, which is a workflow that forgot --pack.
	if *packFile == "" && (*titleFile != "" || *bodyFile != "") {
		_, _ = fmt.Fprintln(stderr, "cerberus: scan: --pr-title-file and --pr-body-file need --pack")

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
		NoScanners: *noScanners, RequireSandbox: *requireSandbox, Fork: *fork, Scanners: scanners.Tools{OSVDB: *osvDB},
		Pack: *packFile, PRTitleFile: *titleFile, PRBodyFile: *bodyFile,
	}, stdout)

	return exit(outcome.Blocks(), err, stderr)
}

// reasonTimeout bounds one reason run, retries included.
const reasonTimeout = 11 * time.Minute

// reasonCmd asks the model at --provider and --base-url about the pack and
// writes model.json. The endpoint comes from these flags, never from the
// pack, which Analyze wrote without secrets: a pack that names another
// endpoint is refused before any key is read (ADR 0010). A model that does
// not answer still writes model.json, marked unavailable, and exits 0 (D6); a
// bad flag, a bad or mismatched pack or a missing key exits 2 and writes
// nothing.
func reasonCmd(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("reason", stderr)
	packFile := fs.String("pack", "", "the pack.json the scan wrote")
	out := fs.String("out", "", "write model.json to this new file; reads ANTHROPIC_API_KEY, or OPENAI_API_KEY for provider openai")
	provider := fs.String("provider", "anthropic", "the model provider this run allows: anthropic, or openai with --base-url; the pack must name the same")
	baseURL := fs.String("base-url", "", "the OpenAI-compatible server for --provider openai: https, or http to localhost, 127.0.0.1 or ::1")

	if code, ok := parse(fs, args); !ok {
		return code
	}

	if fs.NArg() != 0 || *packFile == "" || *out == "" {
		return usage(stderr)
	}

	endpoint, err := app.ParseEndpoint(*provider, *baseURL)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "cerberus: reason:", err)

		return exitUsage
	}

	log := slog.New(slog.NewTextHandler(stderr, nil))
	makeProvider := func(t app.Target) (reason.Provider, error) { return newProvider(t, log) }

	// The job's timeout is 15 minutes, and three 5-minute attempts with their
	// waits can pass it. Stopping at 11 leaves time to write model.json, marked
	// unavailable with the class timeout, and to upload it.
	ctx, cancel := context.WithTimeout(ctx, reasonTimeout)
	defer cancel()

	err = app.Reason(ctx, app.ReasonOptions{Pack: *packFile, Out: *out, Provider: makeProvider, Endpoint: endpoint}, stdout)

	return exit(false, err, stderr)
}

// newProvider reads the key of the provider the run allows, and only that
// key, and makes its client (ADR 0010). The Anthropic key goes only to the
// Messages API; an OpenAI-compatible server gets OPENAI_API_KEY, which may be
// unset only for a server on this machine.
func newProvider(t app.Target, log *slog.Logger) (reason.Provider, error) {
	key, err := modelKey(t.Provider, t.BaseURL)
	if err != nil {
		return nil, err
	}

	return providerWithKey(t, key, log)
}

// modelKey reads the key of the provider the run allows, and only that key.
func modelKey(provider, baseURL string) (string, error) {
	if provider == pack.ProviderOpenAI {
		env, err := config.OpenAIEnv(baseURL)
		if err != nil {
			return "", fmt.Errorf("%w", err)
		}

		return env.Key(), nil
	}

	env, err := config.AnthropicEnv()
	if err != nil {
		return "", fmt.Errorf("%w", err)
	}

	return env.Key(), nil
}

// providerWithKey makes the client of the run's endpoint with a key
// already read.
func providerWithKey(t app.Target, key string, log *slog.Logger) (reason.Provider, error) {
	if t.Provider == pack.ProviderOpenAI {
		o, err := reason.NewOpenAI(t.BaseURL, key, t.Model, log)
		if err != nil {
			return nil, fmt.Errorf("%w", err)
		}

		return o, nil
	}

	return reason.NewAnthropic(key, t.Model, log), nil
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
// same way, then also writes the SARIF log and the job summary, and with
// --post publishes the review to the pull request.
func reportCmd(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("report", stderr)
	sarif := fs.String("sarif", "", "write the SARIF log to this new file")
	summary := fs.String("summary", "", "append the Markdown summary to this file, such as $GITHUB_STEP_SUMMARY")
	packFile := fs.String("pack", "", "the pack.json the Analyze job wrote; needs --model")
	modelFile := fs.String("model", "", "the model.json the Reason job wrote; needs --pack. Model findings Verify cannot prove are dropped")
	modelSkipped := fs.String("model-skipped", "", "why there is no model.json: no-key, fork, dependabot, not-run or review; the review is marked partial")
	pf := postFlags{
		post:      fs.Bool("post", false, "post the summary, inline comments and check run; reads GITHUB_TOKEN, GITHUB_REPOSITORY, GITHUB_API_URL and GITHUB_GRAPHQL_URL"),
		pr:        fs.Int("pr", 0, "the pull request to post to"),
		headSHA:   fs.String("head-sha", "", "the head commit the run is for, 40 lowercase hex; the trace and the pull request must both name it"),
		headRepo:  fs.String("head-repo", "", "the owner/name the pull request's head must come from"),
		bot:       fs.String("bot", "github-actions[bot]", "the login the token posts as; only its comments are changed"),
		checkName: fs.String("check-name", "cerberus", "the check run's name"),
	}

	if code, ok := parse(fs, args); !ok {
		return code
	}

	if fs.NArg() != 1 {
		return usage(stderr)
	}

	// --pack and --model come as a pair; --model-skipped, from a closed set,
	// comes without them.
	if (*packFile == "") != (*modelFile == "") ||
		(*modelSkipped != "" && (!app.ModelSkipValid(*modelSkipped) || *modelFile != "" || *packFile != "")) {
		_, _ = fmt.Fprintln(stderr, "cerberus: report:", app.ErrModelFlags)

		return usage(stderr)
	}

	post, code, ok := pf.options(fs, stderr)
	if !ok {
		return code
	}

	outcome, err := app.Report(ctx, app.ReportOptions{
		Trace: fs.Arg(0), SARIF: *sarif, Summary: *summary,
		Pack: *packFile, Model: *modelFile, ModelSkipped: *modelSkipped, Post: post,
	}, stdout)

	return exit(outcome.Blocks(), err, stderr)
}

// postFlags are report's flags for posting to a pull request.
type postFlags struct {
	post                              *bool
	pr                                *int
	headSHA, headRepo, bot, checkName *string
}

// options checks the posting flags and builds the GitHub client. Without
// --post it returns nil, and a posting flag given anyway is a usage error, so
// a workflow that forgot --post is not silently read as one that posted.
func (pf postFlags) options(fs *flag.FlagSet, stderr io.Writer) (*app.PostOptions, int, bool) {
	if !*pf.post {
		stray := false

		fs.Visit(func(f *flag.Flag) {
			switch f.Name {
			case "pr", "head-sha", "head-repo", "bot", "check-name":
				stray = true
			}
		})

		if stray {
			_, _ = fmt.Fprintln(stderr, "cerberus: report: posting flags need --post")

			return nil, usage(stderr), false
		}

		return nil, exitOK, true
	}

	if *pf.pr <= 0 || !isCommitSHA(*pf.headSHA) {
		_, _ = fmt.Fprintln(stderr, "cerberus: report: --post needs --pr N and --head-sha with 40 lowercase hex digits")

		return nil, usage(stderr), false
	}

	// An empty --head-repo would turn the head repository check off, and an
	// empty --bot or --check-name would match no comment or name no check, so
	// a workflow that expanded an unset variable fails here instead.
	empty := ""

	fs.Visit(func(f *flag.Flag) {
		if (f.Name == "head-repo" || f.Name == "bot" || f.Name == "check-name") && f.Value.String() == "" && empty == "" {
			empty = f.Name
		}
	})

	if empty != "" {
		_, _ = fmt.Fprintf(stderr, "cerberus: report: --%s must not be empty\n", empty)

		return nil, usage(stderr), false
	}

	env, err := config.GitHubEnv()
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "cerberus: report:", err)

		return nil, exitError, false
	}

	client, err := github.New(github.Options{
		APIURL: env.APIURL, GraphQLURL: env.GraphQLURL, Token: env.Token(), Repo: env.Repository, HTTPClient: nil,
	})
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "cerberus: report:", err)

		return nil, exitError, false
	}

	return &app.PostOptions{
		Poster: client, PR: *pf.pr, HeadSHA: *pf.headSHA, HeadRepo: *pf.headRepo, Bot: *pf.bot,
		CheckName: *pf.checkName, Log: slog.New(slog.NewTextHandler(stderr, nil)),
	}, exitOK, true
}

// isCommitSHA is a full SHA-1 object ID as GitHub sends it: the check run and
// the review comments are pinned to it, so an abbreviation is refused.
func isCommitSHA(s string) bool {
	if len(s) != 40 {
		return false
	}

	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}

	return true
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
