package app

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"io/fs"
	"os"
	"time"

	"github.com/MarselOtska/cerberus/internal/changeset"
	"github.com/MarselOtska/cerberus/internal/decide"
	"github.com/MarselOtska/cerberus/internal/gitrepo"
	"github.com/MarselOtska/cerberus/internal/review"
	"github.com/MarselOtska/cerberus/internal/rules"
	"github.com/MarselOtska/cerberus/internal/scanners"
)

// The git modes of the entries that are not regular files.
const (
	modeSymlink fs.FileMode = 0o120000
	modeGitlink fs.FileMode = 0o160000
)

// ScanOptions is one local scan.
type ScanOptions struct {
	// Dir is any directory inside the repository.
	Dir string
	// Base and Head are refs; the scan reviews what head adds since their
	// merge base, as a pull request from head into base would. Head
	// defaults to HEAD.
	Base, Head string
	// FailOn is the lowest severity that fails the scan; zero never fails.
	FailOn review.Severity
	// Trace, when set, is a directory to dump every stage into for replay.
	Trace string
	// Timeout bounds the whole scan; zero means no bound beyond ctx.
	Timeout time.Duration
	// NoScanners skips the external scanners, for a machine that cannot run
	// them. Changed workflows then get the rules only.
	NoScanners bool
	// RequireSandbox makes degraded scanner isolation an error before anything runs.
	RequireSandbox bool
	// Scanners says which scanner binaries to run.
	Scanners scanners.Tools
}

// Scan reviews the change between two refs of a local repository, writes
// the findings and a verdict line to stdout, and returns the outcome. An
// error means the review did not complete and its outcome must not be
// trusted.
func Scan(ctx context.Context, opt ScanOptions, stdout io.Writer) (decide.Outcome, error) {
	// Checked on every run, not only on one that reaches a scanner, so a runner
	// without isolation fails the first time and not on the first workflow change.
	if opt.RequireSandbox {
		if err := scanners.RequireIsolation(); err != nil {
			return 0, fmt.Errorf("scan: %w", err)
		}
	}

	if opt.Timeout > 0 {
		var cancel context.CancelFunc

		ctx, cancel = context.WithTimeout(ctx, opt.Timeout)
		defer cancel()
	}

	made := false

	if opt.Trace != "" {
		var err error
		if made, err = prepareTraceDir(opt.Trace); err != nil {
			return 0, err
		}
	}

	outcome, err := scanRefs(ctx, opt, stdout)
	if err != nil && made {
		// A scan that fails before its trace is written leaves the directory
		// it made empty, so it goes again. os.Remove refuses a directory that
		// is not empty, which keeps a trace already written.
		_ = os.Remove(opt.Trace)
	}

	return outcome, err
}

// scanRefs is Scan after the trace directory is ready.
func scanRefs(ctx context.Context, opt ScanOptions, stdout io.Writer) (decide.Outcome, error) {
	head := opt.Head
	if head == "" {
		head = "HEAD"
	}

	repo, err := gitrepo.Open(ctx, opt.Dir)
	if err != nil {
		return 0, fmt.Errorf("open repository: %w", err)
	}

	opt.Scanners.RepoDir, err = repo.Root(ctx)
	if err != nil {
		return 0, fmt.Errorf("open repository: %w", err)
	}

	baseOID, err := repo.Resolve(ctx, opt.Base)
	if err != nil {
		return 0, fmt.Errorf("base: %w", err)
	}

	headOID, err := repo.Resolve(ctx, head)
	if err != nil {
		return 0, fmt.Errorf("head: %w", err)
	}

	tr, err := collect(ctx, repo, baseOID, headOID, opt)
	if err != nil {
		return 0, err
	}

	if opt.Trace != "" {
		if err := tr.write(opt.Trace); err != nil {
			return 0, err
		}
	}

	if err := report(stdout, tr.findings, tr.outcome, tr.scanned); err != nil {
		return 0, err
	}

	return tr.outcome, nil
}

// collect reads the change, runs the scanners and the rules over it and
// decides. The trees
// are closed when it returns, after their errors have been checked.
func collect(ctx context.Context, repo *gitrepo.Repo, baseOID, headOID string, opt ScanOptions) (trace, error) {
	diff, err := repo.Diff(ctx, baseOID, headOID)
	if err != nil {
		return trace{}, fmt.Errorf("diff: %w", err)
	}

	parsed, err := changeset.Parse(bytes.NewReader(diff))
	if err != nil {
		return trace{}, fmt.Errorf("diff: %w", err)
	}

	commits, err := repo.Commits(ctx, baseOID, headOID)
	if err != nil {
		return trace{}, fmt.Errorf("commits: %w", err)
	}

	texts, err := commitTexts(commits)
	if err != nil {
		return trace{}, err
	}

	// CODEOWNERS comes from the base tip, as GitHub reads it from the base
	// branch, so the change cannot pick its own reviewers.
	baseTree, err := repo.Tree(ctx, baseOID)
	if err != nil {
		return trace{}, fmt.Errorf("base tree: %w", err)
	}
	defer baseTree.Close()

	headTree, err := repo.Tree(ctx, headOID)
	if err != nil {
		return trace{}, fmt.Errorf("head tree: %w", err)
	}
	defer headTree.Close()

	// The scanners compare against the commit the diff starts from. The base tip
	// also holds what the target branch did since, which this change did not do.
	mergeBase, err := repo.MergeBase(ctx, baseOID, headOID)
	if err != nil {
		return trace{}, fmt.Errorf("merge base: %w", err)
	}

	startTree, err := repo.Tree(ctx, mergeBase)
	if err != nil {
		return trace{}, fmt.Errorf("merge base tree: %w", err)
	}
	defer startTree.Close()

	in := rules.Input{Diff: parsed, Text: texts, Base: baseTree, Head: headTree, Fork: false}

	var log *readLog
	if opt.Trace != "" {
		log = newReadLog()
		in.Base = recordingTree{side: sideBase, tree: baseTree, log: log}
		in.Head = recordingTree{side: sideHead, tree: headTree, log: log}
	}

	// The scanners read the trees themselves: reads.json records what the rules
	// asked, and replay gets the scanners' results from their own trace file.
	scanned, err := runScanners(ctx, opt, parsed, startTree, headTree)
	if err != nil {
		return trace{}, err
	}

	findings, outcome := evaluate(in, scanned.Findings, opt.FailOn)

	// A tree answers "not found" once a read fails, so the findings are only
	// trustworthy if neither tree failed (T1). The context is checked first
	// because a timeout surfaces in the trees as a broken pipe.
	if err := ctx.Err(); err != nil {
		return trace{}, fmt.Errorf("scan: %w", err)
	}

	if err := baseTree.Err(); err != nil {
		return trace{}, fmt.Errorf("base tree: %w", err)
	}

	if err := headTree.Err(); err != nil {
		return trace{}, fmt.Errorf("head tree: %w", err)
	}

	if err := startTree.Err(); err != nil {
		return trace{}, fmt.Errorf("merge base tree: %w", err)
	}

	tr := trace{
		meta: traceMeta{
			Format: traceFormat, Cerberus: Version(), Base: baseOID, Head: headOID,
			FailOn: failOnName(opt.FailOn), Fork: false,
		},
		diff:     diff,
		commits:  commits,
		reads:    nil,
		scanned:  scanned,
		findings: findings,
		outcome:  outcome,
	}
	if log != nil {
		tr.reads = log.reads
	}

	return tr, nil
}

// runScanners scans the workflows the change adds or modifies. A deleted file
// has nothing left to scan. An error here ends the review (D6).
func runScanners(ctx context.Context, opt ScanOptions, diff changeset.Diff, base, head scanners.Tree) (scanners.Report, error) {
	if opt.NoScanners {
		return scanners.Report{Findings: nil, Degraded: false, Skipped: true}, nil
	}

	found, err := scanners.Run(ctx, opt.Scanners, scannerInput(diff, base, head))
	if err != nil {
		return scanners.Report{}, fmt.Errorf("scanners: %w", err)
	}

	return found, nil
}

// scannerInput lists the regular files the change leaves in head. A symlink or a
// submodule has no workflow text of its own to scan.
func scannerInput(diff changeset.Diff, base, head scanners.Tree) scanners.Input {
	in := scanners.Input{Changed: nil, Renames: nil, Base: base, Head: head}

	for _, f := range diff.Files {
		if f.Status == changeset.StatusDeleted || f.NewMode == modeSymlink || f.NewMode == modeGitlink {
			continue
		}

		in.Changed = append(in.Changed, f.Path())

		if f.Status == changeset.StatusRenamed {
			in.Renames = append(in.Renames, scanners.Rename{Old: f.OldPath, New: f.NewPath})
		}
	}

	return in
}
