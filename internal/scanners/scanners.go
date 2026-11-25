// Package scanners runs external security scanners over the workflows a change
// touches and reports what the change adds: each scanner runs on both sides and
// the base's findings are subtracted. Every scanner runs through
// internal/scanners/sandbox, because the files it reads belong to the pull
// request. What a scanner prints quotes those files, so none of its text is kept
// and no error here ever repeats it (threat T10). A scanner that crashes, hangs
// or prints something unreadable is an error: reading it as "no findings" would
// fail open (decision D6).
package scanners

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/MarselOtska/cerberus/internal/changeset"
	"github.com/MarselOtska/cerberus/internal/classify"
	"github.com/MarselOtska/cerberus/internal/review"
	"github.com/MarselOtska/cerberus/internal/scanners/sandbox"
	"github.com/MarselOtska/cerberus/internal/scanners/sarif"
)

const (
	nameZizmor     = "zizmor"
	nameActionlint = "actionlint"

	defaultTimeout = 60 * time.Second

	// The limits sit far above what either scanner needs for a repository's
	// workflows, and low enough that a hostile file cannot exhaust a runner.
	limitCPUSeconds = 60
	limitMemory     = 4 << 30
	limitFileSize   = 64 << 20
	// RLIMIT_NPROC counts every process the user owns, not only the scanner's.
	limitProcesses = 4096
	maxStdout      = 32 << 20
	maxStderr      = 64 << 10

	// maxTreeFiles and maxTreeBytes bound what one side of a scan writes to disk.
	maxTreeFiles = 200
	maxTreeBytes = 32 << 20

	// maxParallel bounds the scanners running at once.
	maxParallel = 4

	dirMode  = 0o700
	fileMode = 0o600
)

// The errors are fixed text: scanner output must not reach a log through them.
var (
	// ErrScannerMissing means a scanner is needed and not installed.
	ErrScannerMissing = errors.New("scanner is not installed")
	// ErrScannerFailed means a scanner exited in a way that reports no result.
	ErrScannerFailed = errors.New("scanner failed")
	// ErrMalformedOutput means a scanner printed something unreadable.
	ErrMalformedOutput = errors.New("scanner output is malformed")
	// ErrTree means the commit's changed files could not be written out for scanning.
	ErrTree = errors.New("changed files cannot be prepared for scanning")
	// ErrTooLarge means the change has more files or bytes than a scan takes.
	ErrTooLarge = errors.New("the change exceeds the scanner caps")
	// ErrDatabaseMissing means --osv-db names a directory that does not exist or
	// lacks an ecosystem the change needs.
	ErrDatabaseMissing = errors.New("the OSV database is missing or incomplete")
	// ErrScannerInRepo means a scanner binary lies inside the repository under
	// review, where the change being reviewed could have chosen it.
	ErrScannerInRepo = errors.New("scanner binary is inside the repository under review")
	// ErrDatabaseInRepo means the OSV database lies inside the repository under
	// review, where the change could have written it, or holds that repository
	// or the temporary directory, which the sandbox would then grant whole.
	ErrDatabaseInRepo = errors.New("the OSV database is inside, or holds, the repository under review or the temporary directory")
	// ErrSandboxDegraded means full isolation was required and is not available.
	ErrSandboxDegraded = errors.New("sandbox isolation is degraded on this machine (run cerberus doctor for details)")
	// ErrVersionMismatch means a scanner did not report the version this build pins.
	ErrVersionMismatch = errors.New("scanner version differs from the pinned version")
)

// Tools says which scanner binaries to run. An empty path is looked up on PATH.
type Tools struct {
	Zizmor     string
	Actionlint string
	Gitleaks   string
	OSVScanner string
	// OSVDB is the offline OSV database directory. Empty skips the dependency
	// check with a note; Cerberus never downloads a database.
	OSVDB string
	// Timeout bounds each scanner run; zero means the default.
	Timeout time.Duration
	// RepoDir is the repository under review. A scanner binary inside it is
	// refused; empty skips that check.
	RepoDir string
}

// Tree is one commit of the change. *gitrepo.Tree implements it.
type Tree interface {
	File(p review.Untrusted) (review.Untrusted, bool)
}

// Rename is a file the change moved.
type Rename struct {
	Old, New review.Untrusted
}

// Input is what one scan looks at.
type Input struct {
	// Changed lists the paths the change adds or modifies.
	Changed []review.Untrusted
	// Renames maps the changed paths that moved to where they were in Base.
	Renames []Rename
	// Texts is the pull request text outside the diff, as pseudo-files.
	Texts []changeset.Text
	// Base and Head are the two sides of the change.
	Base, Head Tree
}

// Report is what the scanners found.
type Report struct {
	Findings []review.Finding
	// Degraded is true when the scanners ran without full isolation.
	Degraded bool
	// Skipped is true when the user turned the scanners off.
	Skipped bool
	// Secrets holds every secret gitleaks found on either side, old ones too, so
	// that whatever quotes the change can mask them. It is never printed.
	Secrets []review.Untrusted
	// Notes are fixed sentences about what was not scanned and why.
	Notes []string
	// Withheld lists the paths, on either side, whose content no secret scan
	// read, sorted. Nothing could mask a secret in them, so a trace must not
	// hold their content.
	Withheld []review.Untrusted
}

// Run scans the change and reports the findings head has and base does not:
// zizmor and actionlint on the changed workflows, gitleaks on every changed file
// and on the pull request text. A change with nothing to scan needs no scanner
// and returns an empty report. Any scanner failure is an error, with no partial
// findings, so the caller can fail closed. The findings come back unmasked,
// with the evidence of each withheld path replaced: the caller masks them with
// Secrets once, beside the rules' findings. A second pass nested the
// placeholders (review round 4).
func Run(ctx context.Context, tools Tools, in Input) (Report, error) {
	p, err := planRun(tools, in)
	if err != nil {
		return Report{}, err
	}

	files, leaks, deps, db, notes := p.files, p.leaks, p.deps, p.db, p.notes

	if len(files) == 0 && len(leaks.head) == 0 && len(leaks.unscanned) == 0 && len(deps.head) == 0 {
		return Report{Findings: p.unchecked, Degraded: false, Skipped: false, Secrets: nil, Notes: notes, Withheld: untrusted(leaks.withheld)}, nil
	}

	bins, err := resolveAll(tools, needs{workflows: len(files) > 0, leaks: len(leaks.head) > 0, deps: len(deps.head) > 0})
	if err != nil {
		return Report{}, err
	}

	box, err := sandbox.New()
	if err != nil {
		return Report{}, fmt.Errorf("scanners: %w", err)
	}

	dir, err := scratchDir()
	if err != nil {
		return Report{}, err
	}
	defer func() { _ = os.RemoveAll(dir) }()

	at := func(name string) session {
		return session{box: box, dir: filepath.Join(dir, name), timeout: timeoutOf(tools), readOnly: nil, listDirs: false}
	}

	if err := requirePinned(ctx, session{box: box, dir: dir, timeout: timeoutOf(tools), readOnly: nil, listDirs: false}, bins); err != nil {
		return Report{}, err
	}

	var findings []review.Finding

	if len(files) > 0 {
		findings, err = scanWorkflows(ctx, bins, at, in, files)
		if err != nil {
			return Report{}, err
		}
	}

	leaked, secrets, err := scanLeaks(ctx, bins.gitleaks, at("leaks-head"), at("leaks-base"), &leaks)
	if err != nil {
		return Report{}, err
	}

	findings = append(findings, leaked...)

	if len(deps.head) > 0 {
		vulnerable, err := scanDeps(ctx, bins.osv, db, at("deps-head"), at("deps-base"), deps)
		if err != nil {
			return Report{}, err
		}

		findings = append(findings, vulnerable...)
	}

	findings = append(findings, p.unchecked...)
	slices.SortStableFunc(findings, compareFindings)

	withheld := untrusted(leaks.withheld)
	WithholdEvidence(findings, withheld)

	return Report{
		Findings: findings, Degraded: len(box.Isolation().Degraded) > 0, Skipped: false,
		Secrets: secrets, Notes: notes, Withheld: withheld,
	}, nil
}

// runPlan is what Run scans before any scanner starts.
type runPlan struct {
	files []string
	leaks leakPlan
	deps  depPlan
	// unchecked are the deps findings on changed dependency files no scanner
	// reads.
	unchecked []review.Finding
	db        string
	notes     []string
}

// planRun lists the files each scanner reads and checks the OSV database, so
// an input the scanners cannot take fails before any of them runs.
func planRun(tools Tools, in Input) (runPlan, error) {
	files, err := targets(in)
	if err != nil {
		return runPlan{}, err
	}

	leaks, err := planLeaks(in)
	if err != nil {
		return runPlan{}, err
	}

	deps, unchecked, err := planDeps(in)
	if err != nil {
		return runPlan{}, err
	}

	slices.SortStableFunc(unchecked, compareFindings)

	db, deps, notes, err := osvDatabase(tools, deps)
	if err != nil {
		return runPlan{}, err
	}

	return runPlan{files: files, leaks: leaks, deps: deps, unchecked: unchecked, db: db, notes: notes}, nil
}

// scratchDir makes the directory a run writes its inputs into, by its real
// path, because Landlock rules follow it and macOS links /tmp.
func scratchDir() (string, error) {
	dir, err := os.MkdirTemp("", "cerberus-scan-")
	if err != nil {
		return "", fmt.Errorf("scanners: %w", err)
	}

	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		_ = os.RemoveAll(dir)

		return "", fmt.Errorf("scanners: %w", err)
	}

	return resolved, nil
}

// scanWorkflows runs zizmor and actionlint on both sides of the changed
// workflows and subtracts base from head.
func scanWorkflows(ctx context.Context, bins binaries, at func(string) session, in Input, files []string) ([]review.Finding, error) {
	headsOf := basePaths(in, files)

	head, err := prepare(at("head"), in.Head, files)
	if err != nil {
		return nil, err
	}

	base, err := prepare(at("base"), in.Base, sortedKeys(headsOf))
	if err != nil {
		return nil, err
	}

	if err := scanAll(ctx, bins, at("canary"), []*view{head, base}); err != nil {
		return nil, err
	}

	return differential(head, base, headsOf)
}

// differential normalizes both sides and subtracts base from head.
func differential(head, base *view, headsOf map[string][]string) ([]review.Finding, error) {
	headFound, err := head.occurrences()
	if err != nil {
		return nil, err
	}

	baseFound, err := base.occurrences()
	if err != nil {
		return nil, err
	}

	return subtract(headFound, baseFound, headsOf), nil
}

// session is one directory's sandbox and working directory.
type session struct {
	box     *sandbox.Sandbox
	dir     string
	timeout time.Duration
	// readOnly lists directories outside dir the scanner may read.
	readOnly []string
	// listDirs lets the scanner list every directory: see sandbox.Spec.ListDirs.
	listDirs bool
}

// binaries are the resolved scanner paths. A scanner the change does not need
// is empty and is neither looked up nor run.
type binaries struct {
	zizmor, actionlint, gitleaks, osv string
}

// view is one side of the change and what the scanners said about it. Each
// field is written by one goroutine at a time: scanAll runs zizmor and actionlint
// on different fields, and each rerun on its own element of single.
type view struct {
	session session
	// files lists the materialized paths, sorted.
	files []string
	// sources holds each materialized file.
	sources map[string]source

	zizmor     []sarif.Result
	actionlint []sarif.Result
	// refused is true when zizmor would not collect the whole set.
	refused bool
	// single is zizmor's answer per file after it refused the set.
	single [][]sarif.Result
}

// scanAll runs the scanners on every side, then finds which files zizmor refused
// on the sides where it refused the set.
func scanAll(ctx context.Context, bins binaries, canary session, views []*view) error {
	if err := runWhole(ctx, bins, views); err != nil {
		return err
	}

	if err := auditRefused(ctx, bins.zizmor, canary, views); err != nil {
		return err
	}

	for _, v := range views {
		if err := v.settle(); err != nil {
			return err
		}
	}

	return nil
}

// runWhole runs both scanners on the full set of files of every side.
func runWhole(ctx context.Context, bins binaries, views []*view) error {
	group, groupCtx := errgroup.WithContext(ctx)
	group.SetLimit(maxParallel)

	for _, v := range views {
		if len(v.files) == 0 {
			continue
		}

		group.Go(func() error { return v.runZizmor(groupCtx, bins.zizmor) })
		group.Go(func() error { return v.runActionlint(groupCtx, bins.actionlint) })
	}

	if err := group.Wait(); err != nil {
		return fmt.Errorf("scanners: %w", err)
	}

	return nil
}

// auditRefused audits alone each file of a side whose set zizmor refused. A
// refusal counts only once the canary shows that this zizmor, in this sandbox,
// can audit a file at all.
func auditRefused(ctx context.Context, zizmor string, canary session, views []*view) error {
	if !slices.ContainsFunc(views, func(v *view) bool { return v.refused }) {
		return nil
	}

	if err := canary.verifyCanary(ctx, zizmor); err != nil {
		return fmt.Errorf("scanners: %w", err)
	}

	group, groupCtx := errgroup.WithContext(ctx)
	group.SetLimit(maxParallel)

	for _, v := range views {
		if !v.refused {
			continue
		}

		v.single = make([][]sarif.Result, len(v.files))

		for i := range v.files {
			group.Go(func() error { return v.auditOne(groupCtx, zizmor, i) })
		}
	}

	if err := group.Wait(); err != nil {
		return fmt.Errorf("scanners: %w", err)
	}

	return nil
}

func (v *view) runZizmor(ctx context.Context, bin string) error {
	res, err := v.session.exec(ctx, bin, zizmorArgs(v.files))
	if err != nil {
		return fmt.Errorf("%s: %w", nameZizmor, err)
	}

	if isRefusal(res, v.files) {
		v.refused = true

		return nil
	}

	v.zizmor, err = readZizmor(res)

	return err
}

// auditOne asks zizmor about one file of a set it refused.
func (v *view) auditOne(ctx context.Context, bin string, i int) error {
	res, err := v.session.exec(ctx, bin, zizmorArgs(v.files[i:i+1]))
	if err != nil {
		return fmt.Errorf("%s: %w", nameZizmor, err)
	}

	if isRefusal(res, v.files[i:i+1]) {
		v.single[i] = []sarif.Result{notAudited(v.files[i])}

		return nil
	}

	v.single[i], err = readZizmor(res)

	return err
}

// settle merges the per-file answers. If zizmor refused the set and then accepted
// every file, something else made it exit, so the scan fails closed.
func (v *view) settle() error {
	if !v.refused {
		return nil
	}

	found := false

	for _, results := range v.single {
		found = found || slices.ContainsFunc(results, func(r sarif.Result) bool { return r.RuleID == ruleNotAudited })
		v.zizmor = append(v.zizmor, results...)
	}

	if !found {
		return fmt.Errorf("%s: %w", nameZizmor, ErrScannerFailed)
	}

	return nil
}

// occurrences normalizes everything the scanners said about this side.
func (v *view) occurrences() ([]occurrence, error) {
	found := make([]occurrence, 0, len(v.zizmor)+len(v.actionlint))

	for _, r := range slices.Concat(v.zizmor, v.actionlint) {
		o, err := normalize(r, v.sources)
		if err != nil {
			return nil, err
		}

		found = append(found, o)
	}

	return found, nil
}

// readZizmor reads a finished zizmor run. --no-exit-codes makes every exit but 0
// a failure to scan.
func readZizmor(res sandbox.Result) ([]sarif.Result, error) {
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("%s: exit code %d: %w", nameZizmor, res.ExitCode, ErrScannerFailed)
	}

	results, err := parseZizmor(res.Stdout)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", nameZizmor, err)
	}

	return results, nil
}

// runActionlint lints the workflows of this side. It reads action metadata as a
// broken workflow, so it gets only workflows.
func (v *view) runActionlint(ctx context.Context, bin string) error {
	workflows := slices.DeleteFunc(slices.Clone(v.files), func(p string) bool { return !isWorkflowFile(p) })
	if len(workflows) == 0 {
		return nil
	}

	res, err := v.session.exec(ctx, bin, actionlintArgs(workflows))
	if err != nil {
		return fmt.Errorf("%s: %w", nameActionlint, err)
	}

	// actionlint exits 1 when it found problems, and above that when it could
	// not lint.
	if res.ExitCode != 0 && res.ExitCode != 1 {
		return fmt.Errorf("%s: exit code %d: %w", nameActionlint, res.ExitCode, ErrScannerFailed)
	}

	results, err := parseActionlint(res.Stdout)
	if err != nil {
		return fmt.Errorf("%s: %w", nameActionlint, err)
	}

	// The exit code and the report must agree, or one of them is wrong.
	if (res.ExitCode == 1) != (len(results) > 0) {
		return fmt.Errorf("%s: %w", nameActionlint, ErrMalformedOutput)
	}

	v.actionlint = results

	return nil
}

func (s session) exec(ctx context.Context, bin string, args []string) (sandbox.Result, error) {
	res, err := s.box.Run(ctx, spec(bin, args, s))
	if err != nil {
		return sandbox.Result{}, fmt.Errorf("run: %w", err)
	}

	return res, nil
}

func spec(bin string, args []string, s session) sandbox.Spec {
	return sandbox.Spec{
		Path:     bin,
		Args:     args,
		Dir:      s.dir,
		ReadOnly: s.readOnly,
		ListDirs: s.listDirs,
		Timeout:  s.timeout,
		Limits: sandbox.Limits{
			CPUSeconds:    limitCPUSeconds,
			MemoryBytes:   limitMemory,
			FileSizeBytes: limitFileSize,
			Processes:     limitProcesses,
		},
		MaxStdout: maxStdout,
		MaxStderr: maxStderr,
	}
}

func timeoutOf(tools Tools) time.Duration {
	if tools.Timeout > 0 {
		return tools.Timeout
	}

	return defaultTimeout
}

// zizmorArgs never lets the repository configure the scan: a pull request could
// otherwise switch off the audits that would flag it. --no-ignores does the
// same for inline "zizmor: ignore" comments. --strict-collection stays on because
// without it a file zizmor cannot parse would pass unread.
func zizmorArgs(files []string) []string {
	args := []string{
		"--offline",
		"--no-config",
		"--no-ignores",
		"--no-exit-codes",
		"--no-progress",
		"--color=never",
		"--strict-collection",
		"--persona=pedantic",
		"--format=sarif",
	}

	return append(args, operands(files)...)
}

// actionlintArgs disables shellcheck and pyflakes, which would run further
// binaries on the pull request's scripts, and any repository config.
func actionlintArgs(files []string) []string {
	args := []string{
		"-no-color",
		"-shellcheck=",
		"-pyflakes=",
		"-format", "{{json .}}",
		"-config-file", os.DevNull,
	}

	return append(args, operands(files)...)
}

// operands prefixes each path so a file named like a flag stays a file.
func operands(files []string) []string {
	out := make([]string, 0, len(files))
	for _, f := range files {
		out = append(out, "./"+f)
	}

	return out
}

// targets lists the changed workflows, sorted and without repeats. A changed
// workflow the head commit does not have is an error: scanning around it would
// report a clean result for a file nobody looked at.
func targets(in Input) ([]string, error) {
	var files []string

	for _, p := range in.Changed {
		if classify.Of(p) == classify.KindWorkflow {
			files = append(files, p.Raw())
		}
	}

	slices.Sort(files)
	files = slices.Compact(files)

	if len(files) > maxTreeFiles {
		return nil, ErrTooLarge
	}

	for _, f := range files {
		if !isSafePath(f) {
			return nil, fmt.Errorf("unsafe path: %w", ErrTree)
		}

		if _, ok := in.Head.File(review.NewUntrusted(f)); !ok {
			return nil, fmt.Errorf("changed workflow not in head: %w", ErrTree)
		}
	}

	return files, nil
}

// basePaths maps each base workflow the scan compares against to the head paths
// it became. A head file with no workflow behind it in base has no entry, so all
// of its findings are new. A rename counts only inside one directory, compared
// byte for byte: GitHub runs only .github/workflows, spelled exactly so, and an
// action is called by its directory, so a file moved in from anywhere else is new
// where it lands.
func basePaths(in Input, files []string) map[string][]string {
	oldPath := make(map[string]string, len(in.Renames))
	for _, r := range in.Renames {
		oldPath[r.New.Raw()] = r.Old.Raw()
	}

	headsOf := make(map[string][]string, len(files))

	for _, file := range files {
		old, moved := oldPath[file]
		if !moved || path.Dir(old) != path.Dir(file) {
			old = file
		}

		p := review.NewUntrusted(old)
		if classify.Of(p) != classify.KindWorkflow {
			continue
		}

		if _, ok := in.Base.File(p); ok {
			headsOf[old] = append(headsOf[old], file)
		}
	}

	return headsOf
}

func sortedKeys(m map[string][]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}

	slices.Sort(keys)

	return keys
}

// isWorkflowFile tells a workflow from action metadata, which classify files
// under the same kind.
func isWorkflowFile(p string) bool {
	return path.Dir(strings.ToLower(p)) == ".github/workflows"
}

// isSafePath accepts only a clean path that stays below the scan directory.
func isSafePath(p string) bool {
	return filepath.IsLocal(p) && path.Clean(p) == p && !strings.ContainsAny(p, "\\\x00")
}

// prepare writes one side's files for its scanners.
func prepare(s session, tree Tree, files []string) (*view, error) {
	sources, err := materialize(s.dir, tree, files)
	if err != nil {
		return nil, err
	}

	return &view{
		session: s, files: files, sources: sources,
		zizmor: nil, actionlint: nil, refused: false, single: nil,
	}, nil
}

// materialize writes the given files of a commit to dir and returns what the
// findings about them need. Only these files: the repository's own scanner
// configuration must never reach a scanner. Writes go through os.Root so that no
// path can leave dir.
func materialize(dir string, tree Tree, files []string) (map[string]source, error) {
	if err := os.Mkdir(dir, dirMode); err != nil {
		return nil, fmt.Errorf("create scan directory: %w", ErrTree)
	}

	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("open scan directory: %w", ErrTree)
	}
	defer func() { _ = root.Close() }()

	sources := make(map[string]source, len(files))
	total := 0

	for _, file := range files {
		content, ok := tree.File(review.NewUntrusted(file))
		if !ok {
			return nil, fmt.Errorf("listed workflow unreadable: %w", ErrTree)
		}

		total += content.Len()
		if total > maxTreeBytes {
			return nil, ErrTooLarge
		}

		if err := writeFile(root, file, content.Raw()); err != nil {
			return nil, err
		}

		sources[file] = newSource(content.Raw())
	}

	return sources, nil
}

// writeFile creates one regular file. O_EXCL fails closed when two commit paths
// collapse into one on a case-insensitive file system.
func writeFile(root *os.Root, name, content string) error {
	if !isSafePath(name) {
		return fmt.Errorf("unsafe path: %w", ErrTree)
	}

	if err := root.MkdirAll(path.Dir(name), dirMode); err != nil {
		return fmt.Errorf("create directory: %w", ErrTree)
	}

	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, fileMode)
	if err != nil {
		return fmt.Errorf("create file: %w", ErrTree)
	}

	_, err = f.WriteString(content)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}

	if err != nil {
		return fmt.Errorf("write file: %w", ErrTree)
	}

	return nil
}

// needs says which scanners a change needs.
type needs struct {
	workflows, leaks, deps bool
}

// resolveAll finds the scanners the change needs.
func resolveAll(tools Tools, need needs) (binaries, error) {
	var (
		bins binaries
		err  error
	)

	if need.workflows {
		if bins.zizmor, err = resolve(tools.Zizmor, nameZizmor, tools.RepoDir); err != nil {
			return binaries{}, err
		}

		if bins.actionlint, err = resolve(tools.Actionlint, nameActionlint, tools.RepoDir); err != nil {
			return binaries{}, err
		}
	}

	if need.leaks {
		if bins.gitleaks, err = resolve(tools.Gitleaks, nameGitleaks, tools.RepoDir); err != nil {
			return binaries{}, err
		}
	}

	if need.deps {
		if bins.osv, err = resolve(tools.OSVScanner, nameOSVScanner, tools.RepoDir); err != nil {
			return binaries{}, err
		}
	}

	return bins, nil
}

// resolve finds a scanner's binary and returns the real file, because the sandbox
// grants exactly the file it runs. A binary in the repository under review is
// refused: the change could have chosen it, or a link there, and a scanner it
// chose would report whatever the change needs.
func resolve(configured, name, repoDir string) (string, error) {
	found := configured

	if found == "" {
		var err error

		found, err = exec.LookPath(name)
		if err != nil {
			return "", fmt.Errorf("%s: %w", name, ErrScannerMissing)
		}
	}

	abs, err := filepath.Abs(found)
	if err != nil {
		return "", fmt.Errorf("%s: %w", name, ErrScannerMissing)
	}

	target, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", fmt.Errorf("%s: %w", name, ErrScannerMissing)
	}

	info, err := os.Stat(target)
	if err != nil || info.IsDir() {
		return "", fmt.Errorf("%s: %w", name, ErrScannerMissing)
	}

	if repoDir != "" && (insideRepo(repoDir, abs) || insideRepo(repoDir, target)) {
		return "", fmt.Errorf("%s: %w", name, ErrScannerInRepo)
	}

	return target, nil
}

// insideRepo says whether bin lies under repoDir. It compares directories by
// identity, since a case-insensitive file system spells one directory many ways,
// and answers yes when it cannot tell.
func insideRepo(repoDir, bin string) bool {
	root, err := os.Stat(repoDir)
	if err != nil {
		return true
	}

	for dir := filepath.Dir(bin); ; dir = filepath.Dir(dir) {
		info, err := os.Stat(dir)
		if err != nil || os.SameFile(root, info) {
			return true
		}

		if dir == filepath.Dir(dir) {
			return false
		}
	}
}

func untrusted(raw []string) []review.Untrusted {
	if len(raw) == 0 {
		return nil
	}

	out := make([]review.Untrusted, 0, len(raw))
	for _, r := range raw {
		out = append(out, review.NewUntrusted(r))
	}

	return out
}
