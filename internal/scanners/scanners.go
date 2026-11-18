// Package scanners runs external security scanners over the workflows a change
// touches and turns their reports into findings. Every scanner runs through
// internal/scanners/sandbox, because the files it reads belong to the pull
// request. What a scanner prints quotes those files, so it stays
// review.Untrusted and no error here ever repeats it (threat T10). A scanner
// that crashes, hangs or prints something unreadable is an error: reading it
// as "no findings" would fail open (decision D6).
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

	"github.com/MarselOtska/cerberus/internal/classify"
	"github.com/MarselOtska/cerberus/internal/review"
	"github.com/MarselOtska/cerberus/internal/scanners/sandbox"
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

	// maxTreeFiles and maxTreeBytes bound what one scan writes to disk.
	maxTreeFiles = 1000
	maxTreeBytes = 32 << 20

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
	// ErrTree means the commit's workflows could not be written out for scanning.
	ErrTree = errors.New("workflows cannot be prepared for scanning")
	// ErrTooLarge means the commit's workflows exceed the scan's caps.
	ErrTooLarge = errors.New("workflows exceed the scanner caps")
)

// Tools says which scanner binaries to run. An empty path is looked up on PATH.
type Tools struct {
	Zizmor     string
	Actionlint string
	// Timeout bounds each scanner run; zero means the default.
	Timeout time.Duration
}

// Tree is the commit under review. *gitrepo.Tree implements it.
type Tree interface {
	Paths() []review.Untrusted
	File(p review.Untrusted) (review.Untrusted, bool)
}

// Input is what one scan looks at.
type Input struct {
	// Changed lists the paths the change adds or modifies.
	Changed []review.Untrusted
	// Head is the commit those paths are read from.
	Head Tree
}

// Report is what the scanners found.
type Report struct {
	Findings []review.Finding
	// Degraded is true when the scanners ran without full isolation.
	Degraded bool
}

// Run scans the changed workflows. A change that touches none needs no scanner
// and returns an empty report. Any scanner failure is an error, with no
// partial findings, so the caller can fail closed.
func Run(ctx context.Context, tools Tools, in Input) (Report, error) {
	files, err := targets(in)
	if err != nil {
		return Report{}, err
	}

	if len(files) == 0 {
		return Report{}, nil
	}

	zizmor, err := resolve(tools.Zizmor, nameZizmor)
	if err != nil {
		return Report{}, err
	}

	actionlint, err := resolve(tools.Actionlint, nameActionlint)
	if err != nil {
		return Report{}, err
	}

	box, err := sandbox.New(ctx)
	if err != nil {
		return Report{}, fmt.Errorf("scanners: %w", err)
	}

	dir, err := os.MkdirTemp("", "cerberus-scan-")
	if err != nil {
		return Report{}, fmt.Errorf("scanners: %w", err)
	}
	defer func() { _ = os.RemoveAll(dir) }()

	// The real directory, because bubblewrap binds it and macOS links /tmp.
	dir, err = filepath.EvalSymlinks(dir)
	if err != nil {
		return Report{}, fmt.Errorf("scanners: %w", err)
	}

	if err := materialize(dir, in.Head); err != nil {
		return Report{}, err
	}

	s := session{box: box, dir: dir, timeout: timeoutOf(tools)}

	findings, err := s.scan(ctx, zizmor, actionlint, files)
	if err != nil {
		return Report{}, err
	}

	sortFindings(findings)

	return Report{Findings: findings, Degraded: len(box.Isolation().Degraded) > 0}, nil
}

// session is one scan's sandbox and working directory.
type session struct {
	box     *sandbox.Sandbox
	dir     string
	timeout time.Duration
}

func (s session) scan(ctx context.Context, zizmor, actionlint string, files []string) ([]review.Finding, error) {
	findings, err := s.runZizmor(ctx, zizmor, files)
	if err != nil {
		return nil, err
	}

	// actionlint reads action metadata as a broken workflow.
	workflows := slices.DeleteFunc(slices.Clone(files), func(p string) bool { return !isWorkflowFile(p) })
	if len(workflows) == 0 {
		return findings, nil
	}

	linted, err := s.runActionlint(ctx, actionlint, workflows)
	if err != nil {
		return nil, err
	}

	return append(findings, linted...), nil
}

func (s session) runZizmor(ctx context.Context, bin string, files []string) ([]review.Finding, error) {
	res, err := s.exec(ctx, bin, zizmorArgs(files))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", nameZizmor, err)
	}

	// --no-exit-codes makes every exit but 0 a failure to scan.
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("%s: exit code %d: %w", nameZizmor, res.ExitCode, ErrScannerFailed)
	}

	findings, err := parseZizmor(res.Stdout)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", nameZizmor, err)
	}

	return findings, nil
}

func (s session) runActionlint(ctx context.Context, bin string, files []string) ([]review.Finding, error) {
	res, err := s.exec(ctx, bin, actionlintArgs(files))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", nameActionlint, err)
	}

	// actionlint exits 1 when it found problems, and above that when it could
	// not lint.
	if res.ExitCode != 0 && res.ExitCode != 1 {
		return nil, fmt.Errorf("%s: exit code %d: %w", nameActionlint, res.ExitCode, ErrScannerFailed)
	}

	findings, err := parseActionlint(res.Stdout)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", nameActionlint, err)
	}

	// The exit code and the report must agree, or one of them is wrong.
	if (res.ExitCode == 1) != (len(findings) > 0) {
		return nil, fmt.Errorf("%s: %w", nameActionlint, ErrMalformedOutput)
	}

	return findings, nil
}

func (s session) exec(ctx context.Context, bin string, args []string) (sandbox.Result, error) {
	res, err := s.box.Run(ctx, spec(bin, args, s.dir, s.timeout))
	if err != nil {
		return sandbox.Result{}, fmt.Errorf("run: %w", err)
	}

	return res, nil
}

func spec(bin string, args []string, dir string, timeout time.Duration) sandbox.Spec {
	return sandbox.Spec{
		Path:    bin,
		Args:    args,
		Dir:     dir,
		Timeout: timeout,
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
// same for inline "zizmor: ignore" comments.
func zizmorArgs(files []string) []string {
	args := []string{
		"--offline",
		"--no-config",
		"--no-ignores",
		"--no-exit-codes",
		"--no-progress",
		"--color=never",
		"--strict-collection",
		"--format=json-v1",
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

// isWorkflowFile tells a workflow from action metadata, which classify files
// under the same kind.
func isWorkflowFile(p string) bool {
	return path.Dir(strings.ToLower(p)) == ".github/workflows"
}

// isSafePath accepts only a clean path that stays below the scan directory.
func isSafePath(p string) bool {
	return filepath.IsLocal(p) && path.Clean(p) == p
}

// materialize writes the commit's workflows to dir. All of them, not only the
// changed ones, because a workflow can call another by local path. Writes go
// through os.Root so that no path in the commit can leave dir.
func materialize(dir string, tree Tree) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("open scan directory: %w", ErrTree)
	}
	defer func() { _ = root.Close() }()

	count, total := 0, 0

	for _, p := range tree.Paths() {
		if classify.Of(p) != classify.KindWorkflow {
			continue
		}

		count++

		content, ok := tree.File(p)
		if !ok {
			return fmt.Errorf("listed workflow unreadable: %w", ErrTree)
		}

		total += content.Len()
		if count > maxTreeFiles || total > maxTreeBytes {
			return ErrTooLarge
		}

		if err := writeFile(root, p.Raw(), content.Raw()); err != nil {
			return err
		}
	}

	return nil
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

// resolve finds a scanner's binary as an absolute path.
func resolve(configured, name string) (string, error) {
	found := configured

	if found == "" {
		var err error

		found, err = exec.LookPath(name)
		if err != nil {
			return "", fmt.Errorf("%s: %w", name, ErrScannerMissing)
		}
	}

	info, err := os.Stat(found)
	if err != nil || info.IsDir() {
		return "", fmt.Errorf("%s: %w", name, ErrScannerMissing)
	}

	abs, err := filepath.Abs(found)
	if err != nil {
		return "", fmt.Errorf("%s: %w", name, ErrScannerMissing)
	}

	return abs, nil
}

// sortFindings makes a report independent of scanner order.
func sortFindings(findings []review.Finding) {
	slices.SortStableFunc(findings, func(a, b review.Finding) int {
		if c := strings.Compare(a.Path.Raw(), b.Path.Raw()); c != 0 {
			return c
		}

		if a.Line != b.Line {
			return a.Line - b.Line
		}

		if c := strings.Compare(a.RuleID, b.RuleID); c != 0 {
			return c
		}

		return strings.Compare(a.Evidence.Raw(), b.Evidence.Raw())
	})
}
