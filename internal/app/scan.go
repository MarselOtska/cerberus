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
	"github.com/MarselOtska/cerberus/internal/config"
	"github.com/MarselOtska/cerberus/internal/decide"
	"github.com/MarselOtska/cerberus/internal/gitrepo"
	"github.com/MarselOtska/cerberus/internal/pack"
	"github.com/MarselOtska/cerberus/internal/review"
	"github.com/MarselOtska/cerberus/internal/rules"
	"github.com/MarselOtska/cerberus/internal/scanners"
	"github.com/MarselOtska/cerberus/internal/suppress"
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
	// It applies only when FailOnSet is true.
	FailOn review.Severity
	// FailOnSet says FailOn was chosen explicitly, as --fail-on is. It then
	// wins over fail_on in the base branch's .cerberus.yaml; without it the
	// config decides, and high when the config does not say.
	FailOnSet bool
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
	// Fork says the change comes from a fork. The rules weigh agent
	// instruction changes from a fork higher, and the trace records it so the
	// poster can check it against the pull request (T4).
	Fork bool
	// Pack, when set, is a new file to write pack.json to: the context the
	// Reason job sends the model, masked like the trace (ADR 0005).
	Pack string
	// PRTitleFile and PRBodyFile hold the pull request's title and body for
	// the pack. Empty means none, as for a local scan.
	PRTitleFile, PRBodyFile string
}

// Scan reviews the change between two refs of a local repository, writes
// the findings and a verdict line to stdout, and returns the outcome. An
// error means the review did not complete and its outcome must not be
// trusted.
func Scan(ctx context.Context, opt ScanOptions, stdout io.Writer) (decide.Outcome, error) {
	res, err := ScanResult(ctx, opt, stdout)

	return res.Outcome, err
}

// Result is a finished scan as a caller other than the command line needs it,
// such as CerberusBench, which counts the rules that fired (ADR 0013).
type Result struct {
	Outcome decide.Outcome
	// Findings are the ones the terminal shows: after suppressions, masked.
	Findings []review.Finding
	// ScannersSkipped says zizmor, actionlint, gitleaks and osv-scanner did
	// not run, as with NoScanners.
	ScannersSkipped bool
}

// ScanResult is Scan that also returns the findings. An error means the
// review did not complete and the result must not be trusted.
func ScanResult(ctx context.Context, opt ScanOptions, stdout io.Writer) (Result, error) {
	// Checked on every run, not only on one that reaches a scanner, so a runner
	// without isolation fails the first time and not on the first workflow change.
	if opt.RequireSandbox {
		if err := scanners.RequireIsolation(); err != nil {
			return Result{}, fmt.Errorf("scan: %w", err)
		}
	}

	if opt.Pack != "" && opt.NoScanners {
		return Result{}, fmt.Errorf("scan: %w", ErrPackNeedsScanners)
	}

	// Read before the scan, so a bad file fails fast, and only for a pack:
	// the trace does not hold the pull request's text.
	var pr prText

	if opt.Pack != "" {
		var err error
		if pr, err = readPRText(opt.PRTitleFile, opt.PRBodyFile); err != nil {
			return Result{}, err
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
			return Result{}, err
		}
	}

	res, err := scanRefs(ctx, opt, pr, stdout)
	if err != nil && made {
		// A scan that fails before its trace is written leaves the directory
		// it made empty, so it goes again. os.Remove refuses a directory that
		// is not empty, which keeps a trace already written.
		_ = os.Remove(opt.Trace)
	}

	return res, err
}

// scanRefs is Scan after the trace directory is ready.
func scanRefs(ctx context.Context, opt ScanOptions, pr prText, stdout io.Writer) (Result, error) {
	head := opt.Head
	if head == "" {
		head = "HEAD"
	}

	repo, err := gitrepo.Open(ctx, opt.Dir)
	if err != nil {
		return Result{}, fmt.Errorf("open repository: %w", err)
	}

	opt.Scanners.RepoDir, err = repo.Root(ctx)
	if err != nil {
		return Result{}, fmt.Errorf("open repository: %w", err)
	}

	baseOID, err := repo.Resolve(ctx, opt.Base)
	if err != nil {
		return Result{}, fmt.Errorf("base: %w", err)
	}

	headOID, err := repo.Resolve(ctx, head)
	if err != nil {
		return Result{}, fmt.Errorf("head: %w", err)
	}

	tr, err := collect(ctx, repo, baseOID, headOID, opt, pr)
	if err != nil {
		return Result{}, err
	}

	if opt.Trace != "" {
		if err := tr.write(opt.Trace); err != nil {
			return Result{}, err
		}
	}

	if opt.Pack != "" {
		if err := writePack(opt.Pack, pack.Build(tr.pack)); err != nil {
			return Result{}, err
		}
	}

	if err := report(stdout, tr.findings, tr.outcome, tr.scanned, suppressedNote(len(tr.suppressed))...); err != nil {
		return Result{}, err
	}

	return Result{Outcome: tr.outcome, Findings: tr.findings, ScannersSkipped: tr.scanned.Skipped}, nil
}

// collect reads the change, runs the scanners and the rules over it and
// decides. The trees are closed when it returns, after their errors have been
// checked. pr is the pull request's text, empty without --pack.
func collect(ctx context.Context, repo *gitrepo.Repo, baseOID, headOID string, opt ScanOptions, pr prText) (trace, error) {
	diff, parsed, commits, texts, err := readChange(ctx, repo, baseOID, headOID)
	if err != nil {
		return trace{}, err
	}

	trees, err := openTrees(ctx, repo, baseOID, headOID)
	if err != nil {
		return trace{}, err
	}
	defer trees.close()

	cfg, err := loadConfig(ctx, trees.base)
	if err != nil {
		return trace{}, err
	}

	failOn := cfg.FailOn
	if opt.FailOnSet {
		failOn = opt.FailOn
	}

	in := rules.Input{Diff: parsed, Text: texts, Base: trees.base, Head: trees.head, Fork: opt.Fork, AllowRemoteMCP: cfg.AllowRemoteMCP}

	var log *readLog
	if opt.Trace != "" {
		log = newReadLog()
		in.Base = recordingTree{side: sideBase, tree: trees.base, log: log}
		in.Head = recordingTree{side: sideHead, tree: trees.head, log: log}
	}

	// The scanners read the trees themselves: reads.json records what the rules
	// asked, and replay gets the scanners' results from their own trace file.
	scanned, err := runScanners(ctx, opt, parsed, withPRText(texts, pr), trees.start, trees.head)
	if err != nil {
		// A failed tree read makes a scanner see a file as missing; the tree's
		// own error says why, such as a blob over the cap.
		if terr := trees.err(ctx); terr != nil {
			return trace{}, terr
		}

		return trace{}, err
	}

	ev := evaluate(in, scanned.Findings, failOn, cfg.Suppressions, scanned.Withheld)
	findings, outcome := ev.findings, ev.outcome

	// A rule can quote a line that holds a secret gitleaks found, so every
	// finding is masked, not only the scanners'. A line from a file no secret
	// scan read cannot be masked, so it is withheld. The verdict is already made.
	// This is the one place findings are masked: evaluate copied the scanners'
	// findings, so both lists are masked here, once each, and the trace writes
	// them as they are.
	scanners.WithholdEvidence(findings, scanned.Withheld)
	scanners.MaskFindings(findings, scanned.Secrets)
	scanners.MaskFindings(scanned.Findings, scanned.Secrets)
	maskSuppressed(ev.suppressed, scanned.Secrets)

	if err := trees.err(ctx); err != nil {
		return trace{}, err
	}

	tr := trace{
		meta: traceMeta{
			Format: traceFormat, Cerberus: Version(), Base: baseOID, Head: headOID,
			// The threshold the scan used, flag or config, so replay needs neither.
			FailOn: failOnName(failOn), Fork: opt.Fork,
			Suppressions:   traceSuppressions(cfg.Suppressions),
			AllowRemoteMCP: traceAllowRemoteMCP(cfg.AllowRemoteMCP),
		},
		diff:       diff,
		commits:    commits,
		reads:      nil,
		secrets:    scanned.Secrets,
		scanned:    scanned,
		findings:   findings,
		suppressed: ev.suppressed,
		outcome:    outcome,
		// The findings are masked and withheld already; Build masks the
		// hunks, the paths and the pull request's text with the same secrets.
		pack: pack.Input{
			Diff: parsed, Title: pr.title, Body: pr.body, Findings: findings,
			Secrets: scanned.Secrets, Withheld: scanned.Withheld, BaseSHA: baseOID, HeadSHA: headOID,
			Model: cfg.Model, Provider: packProvider(cfg), BaseURL: cfg.BaseURL, BudgetTokens: 0,
		},
	}
	if log != nil {
		tr.reads = log.reads
	}

	return tr, nil
}

// maskSuppressed masks the suppressed findings as the kept ones are, and each
// reason, which an inline comment takes from file text.
func maskSuppressed(sup []suppress.Suppressed, secrets []review.Untrusted) {
	for i := range sup {
		one := []review.Finding{sup[i].Finding}
		scanners.MaskFindings(one, secrets)
		sup[i].Finding = one[0]
		sup[i].Reason = sup[i].Reason.Mask(secrets)
	}
}

// readChange reads the diff and the commits of the change.
func readChange(ctx context.Context, repo *gitrepo.Repo, baseOID, headOID string) ([]byte, changeset.Diff, []changeset.Commit, []changeset.Text, error) {
	diff, err := repo.Diff(ctx, baseOID, headOID)
	if err != nil {
		return nil, changeset.Diff{}, nil, nil, fmt.Errorf("diff: %w", err)
	}

	parsed, err := changeset.Parse(bytes.NewReader(diff))
	if err != nil {
		return nil, changeset.Diff{}, nil, nil, fmt.Errorf("diff: %w", err)
	}

	commits, err := repo.Commits(ctx, baseOID, headOID)
	if err != nil {
		return nil, changeset.Diff{}, nil, nil, fmt.Errorf("commits: %w", err)
	}

	texts, err := commitTexts(commits)
	if err != nil {
		return nil, changeset.Diff{}, nil, nil, err
	}

	return diff, parsed, commits, texts, nil
}

// scanTrees are the three trees a scan reads.
type scanTrees struct {
	// base is the base tip. CODEOWNERS comes from it, as GitHub reads it from
	// the base branch, so the change cannot pick its own reviewers, and so does
	// .cerberus.yaml, so the change cannot loosen its own gate (ADR-0004, T5).
	base *gitrepo.Tree
	// head is the head of the change.
	head *gitrepo.Tree
	// start is the merge base, which the scanners compare against: it is the
	// commit the diff starts from. The base tip also holds what the target
	// branch did since, which this change did not do.
	start *gitrepo.Tree
}

// openTrees opens the base, head and merge-base trees. On an error the trees
// already open are closed.
func openTrees(ctx context.Context, repo *gitrepo.Repo, baseOID, headOID string) (scanTrees, error) {
	var t scanTrees

	var err error

	if t.base, err = repo.Tree(ctx, baseOID); err != nil {
		return scanTrees{}, fmt.Errorf("base tree: %w", err)
	}

	if t.head, err = repo.Tree(ctx, headOID); err != nil {
		t.close()

		return scanTrees{}, fmt.Errorf("head tree: %w", err)
	}

	mergeBase, err := repo.MergeBase(ctx, baseOID, headOID)
	if err != nil {
		t.close()

		return scanTrees{}, fmt.Errorf("merge base: %w", err)
	}

	if t.start, err = repo.Tree(ctx, mergeBase); err != nil {
		t.close()

		return scanTrees{}, fmt.Errorf("merge base tree: %w", err)
	}

	return t, nil
}

// close closes the trees that are open.
func (t scanTrees) close() {
	for _, tree := range []*gitrepo.Tree{t.base, t.head, t.start} {
		if tree != nil {
			tree.Close()
		}
	}
}

// err says whether every read succeeded. A tree answers "not found" once a read
// fails, so the findings are only trustworthy if no tree failed (T1). The
// context is checked first because a timeout surfaces in the trees as a broken
// pipe.
func (t scanTrees) err(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("scan: %w", err)
	}

	if err := t.base.Err(); err != nil {
		return fmt.Errorf("base tree: %w", err)
	}

	if err := t.head.Err(); err != nil {
		return fmt.Errorf("head tree: %w", err)
	}

	if err := t.start.Err(); err != nil {
		return fmt.Errorf("merge base tree: %w", err)
	}

	return nil
}

// runScanners scans the files the change adds or modifies, and the commit
// messages for secrets. A deleted file has nothing left to scan. An error here
// ends the review (D6).
func runScanners(ctx context.Context, opt ScanOptions, diff changeset.Diff, texts []changeset.Text, base, head scanners.Tree) (scanners.Report, error) {
	if opt.NoScanners {
		return scanners.Report{Findings: nil, Degraded: false, Skipped: true, Secrets: nil, Notes: nil, Withheld: nil}, nil
	}

	found, err := scanners.Run(ctx, opt.Scanners, scannerInput(diff, texts, base, head))
	if err != nil {
		return scanners.Report{}, fmt.Errorf("scanners: %w", err)
	}

	return found, nil
}

// scannerInput lists the regular files the change leaves in head. A symlink or a
// submodule has no text of its own to scan.
func scannerInput(diff changeset.Diff, texts []changeset.Text, base, head scanners.Tree) scanners.Input {
	in := scanners.Input{Changed: nil, Renames: nil, Texts: texts, Base: base, Head: head}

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

// packProvider is the pack's name for cfg's provider: none for Anthropic, so
// an Anthropic pack is the bytes it was before providers existed (ADR 0010).
func packProvider(cfg config.Config) string {
	if cfg.Provider == config.ProviderOpenAI {
		return pack.ProviderOpenAI
	}

	return ""
}
