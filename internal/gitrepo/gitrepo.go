// Package gitrepo reads a local repository through the git binary: the diff
// between two commits, the commits on the head side, and file content by
// object ID. Every call is an argument vector, never a shell line, with fixed
// flags that override any config able to change the output format or run a
// program (threat T6). Every read is capped (threat T8).
package gitrepo

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/MarselOtska/cerberus/internal/changeset"
	"github.com/MarselOtska/cerberus/internal/review"
)

// Caps on what a scan reads from git. Hitting one is an error, never a skip:
// skipping the rest would let a large change hide the part that matters.
const (
	// MaxDiffBytes caps the diff output.
	MaxDiffBytes = 64 << 20
	// MaxListBytes caps the ls-tree listing of one commit.
	MaxListBytes = 64 << 20
	// MaxBlobBytes caps one file. It stays above imagetext's 20 MiB input
	// limit, so an oversized image still reaches AGT-003's too-large finding
	// instead of failing the scan.
	MaxBlobBytes = 32 << 20
	// MaxTreeBytes caps the file content one tree serves in total.
	MaxTreeBytes = 256 << 20
	// MaxCommits caps the commits between base and head.
	MaxCommits = 500
	// MaxMessageBytes caps the total size of their messages.
	MaxMessageBytes = 1 << 20
)

const (
	// maxCommitHeader bounds a commit's headers, signatures included.
	maxCommitHeader = 64 << 10
	// smallOutput bounds commands that print a line or a list of IDs.
	smallOutput = 64 << 10
	// waitDelay bounds how long a killed git may hold its pipes open.
	waitDelay = 5 * time.Second
)

// The errors gitrepo returns. Their text is fixed: an error never quotes a
// ref, a path or file content, since any of those can come from the pull
// request and an error message reaches the terminal unescaped.
var (
	// ErrGitMissing means no git binary is on PATH.
	ErrGitMissing = errors.New("git not found on PATH")
	// ErrGitTooOld means git is older than 2.30.
	ErrGitTooOld = errors.New("git 2.30 or newer is required")
	// ErrNotRepo means the directory is not inside a git repository.
	ErrNotRepo = errors.New("not a git repository")
	// ErrBadRef means a ref was empty, looked like an option, or held a NUL
	// or newline, so it was not passed to git.
	ErrBadRef = errors.New("invalid ref")
	// ErrUnknownRef means a ref does not name a commit.
	ErrUnknownRef = errors.New("ref does not name a commit")
	// ErrNoMergeBase means base and head share no history.
	ErrNoMergeBase = errors.New("base and head have no merge base")
	// ErrTooLarge means a read hit one of the size caps.
	ErrTooLarge = errors.New("repository content exceeds a size cap")
	// ErrTooManyCommits means head is more than MaxCommits ahead of base.
	ErrTooManyCommits = errors.New("too many commits between base and head")
	// ErrEncoding means a commit declares a message encoding other than
	// UTF-8, which the rules would misread.
	ErrEncoding = errors.New("commit message encoding is not UTF-8")
	// ErrMissingObject means an object the tree lists is not in the
	// repository.
	ErrMissingObject = errors.New("object missing from the repository")
	// ErrNotRegular means a path names a symlink, a submodule or another
	// entry that is not a regular file.
	ErrNotRegular = errors.New("not a regular file")
	// ErrClosed means a tree was read after Close.
	ErrClosed = errors.New("tree is closed")
	// ErrGit means git failed or could not be started.
	ErrGit = errors.New("git command failed")
	// ErrMalformed means git printed something gitrepo does not expect.
	ErrMalformed = errors.New("unexpected git output")
)

// Repo is a local repository. It holds only the directory: the context of
// each call bounds the git processes that call starts.
type Repo struct {
	dir string
}

// Open checks that a supported git is on PATH and that dir is inside a work
// tree or a bare repository.
func Open(ctx context.Context, dir string) (*Repo, error) {
	v, err := GitVersion(ctx)
	if err != nil {
		return nil, err
	}

	if !v.Supported() {
		return nil, ErrGitTooOld
	}

	if _, err := output(ctx, dir, smallOutput, "rev-parse", "--git-dir"); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, fmt.Errorf("git: %w", ctxErr)
		}

		return nil, ErrNotRepo
	}

	return &Repo{dir: dir}, nil
}

// Root returns the top of the work tree, or the repository itself when it is
// bare.
func (r *Repo) Root(ctx context.Context) (string, error) {
	out, err := output(ctx, r.dir, smallOutput, "rev-parse", "--show-toplevel")
	if err != nil {
		// A bare repository has no work tree to name.
		out, err = output(ctx, r.dir, smallOutput, "rev-parse", "--absolute-git-dir")
		if err != nil {
			return "", err
		}
	}

	root := strings.TrimSuffix(string(out), "\n")
	if root == "" {
		return "", ErrMalformed
	}

	return root, nil
}

// Resolve returns the full object ID of the commit ref names. The ref is
// checked before git sees it, and only the object ID is used afterwards, so
// no user string reaches a position where git reads options (T6, T7).
func (r *Repo) Resolve(ctx context.Context, ref string) (string, error) {
	if ref == "" || strings.HasPrefix(ref, "-") || strings.ContainsAny(ref, "\x00\n") {
		return "", ErrBadRef
	}

	out, err := output(ctx, r.dir, smallOutput,
		"rev-parse", "--verify", "--quiet", "--end-of-options", ref+"^{commit}")
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return "", ErrUnknownRef
		}

		return "", err
	}

	oid := strings.TrimSuffix(string(out), "\n")
	if !ValidOID(oid) {
		return "", ErrMalformed
	}

	return oid, nil
}

// MergeBase returns the commit a change from base to head starts from. base and
// head must be object IDs from Resolve.
func (r *Repo) MergeBase(ctx context.Context, base, head string) (string, error) {
	if !ValidOID(base) || !ValidOID(head) {
		return "", ErrBadRef
	}

	out, err := output(ctx, r.dir, smallOutput, "merge-base", base, head)
	if err != nil {
		if exitCode(err) == 1 {
			return "", ErrNoMergeBase
		}

		return "", err
	}

	oid := strings.TrimSpace(string(out))
	if !ValidOID(oid) {
		return "", ErrBadRef
	}

	return oid, nil
}

// Diff returns git's diff from the merge base of base and head to head, the
// change a pull request proposes. base and head must be object IDs from
// Resolve.
func (r *Repo) Diff(ctx context.Context, base, head string) ([]byte, error) {
	if _, err := r.MergeBase(ctx, base, head); err != nil {
		return nil, err
	}

	// --no-ext-diff and --no-textconv keep config and .gitattributes from
	// running a program; the prefix, relative and color flags pin the format
	// changeset.Parse expects whatever the config says. --ignore-submodules=none
	// keeps a .gitmodules "ignore = all", which the pull request can add, or
	// diff.ignoreSubmodules from hiding a gitlink the change adds.
	return output(ctx, r.dir, MaxDiffBytes,
		"diff", "--no-ext-diff", "--no-textconv", "--no-color", "--no-relative",
		"--src-prefix=a/", "--dst-prefix=b/", "-M", "--submodule=short",
		"--ignore-submodules=none",
		base+"..."+head, "--")
}

// Commits returns the commits reachable from head and not from base, oldest
// first. git log would print messages in a line protocol a message can break
// out of, so the IDs come from rev-list and each commit object is read
// whole by ID.
func (r *Repo) Commits(ctx context.Context, base, head string) ([]changeset.Commit, error) {
	if !ValidOID(base) || !ValidOID(head) {
		return nil, ErrBadRef
	}

	list, err := output(ctx, r.dir, smallOutput,
		"rev-list", "--reverse", "--max-count="+strconv.Itoa(MaxCommits+1), base+".."+head, "--")
	if err != nil {
		return nil, err
	}

	oids, err := parseIDs(list)
	if err != nil {
		return nil, err
	}

	if len(oids) > MaxCommits {
		return nil, ErrTooManyCommits
	}

	if len(oids) == 0 {
		return nil, nil
	}

	cat, err := startCatFile(ctx, r.dir)
	if err != nil {
		return nil, err
	}
	defer cat.close()

	commits := make([]changeset.Commit, 0, len(oids))
	total := 0

	for _, oid := range oids {
		msg, err := readMessage(cat, oid)
		if err != nil {
			return nil, ctxOr(ctx, err)
		}

		total += len(msg)
		if total > MaxMessageBytes {
			return nil, ErrTooLarge
		}

		commits = append(commits, changeset.Commit{SHA: oid, Message: review.NewUntrusted(string(msg))})
	}

	return commits, nil
}

// readMessage reads one commit object and returns the message after its
// headers.
func readMessage(cat *catFile, oid string) ([]byte, error) {
	typ, obj, err := cat.read(oid, maxCommitHeader+MaxMessageBytes)
	if err != nil {
		return nil, err
	}

	if typ != "commit" {
		return nil, ErrMalformed
	}

	header, msg, found := bytes.Cut(obj, []byte("\n\n"))
	if !found {
		header, msg = obj, nil
	}

	if len(header) > maxCommitHeader {
		return nil, ErrTooLarge
	}

	// Continuation lines of a multi-line header start with a space, so only
	// a real encoding header matches.
	for line := range bytes.SplitSeq(header, []byte("\n")) {
		if name, ok := bytes.CutPrefix(line, []byte("encoding ")); ok &&
			!strings.EqualFold(string(name), "utf-8") && !strings.EqualFold(string(name), "utf8") {
			return nil, ErrEncoding
		}
	}

	return msg, nil
}

// parseIDs splits newline-separated object IDs and checks each one.
func parseIDs(out []byte) ([]string, error) {
	s := strings.TrimSuffix(string(out), "\n")
	if s == "" {
		return nil, nil
	}

	ids := strings.Split(s, "\n")
	for _, id := range ids {
		if !ValidOID(id) {
			return nil, ErrMalformed
		}
	}

	return ids, nil
}

// ValidOID reports whether s is a full object ID: 40 (SHA-1) or 64
// (SHA-256) lowercase hex digits. It is the same rule changeset applies to
// commit IDs.
func ValidOID(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}

	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}

	return true
}

// hardening comes before every git subcommand. The -c settings override
// repository and user config that would change the output the parsers read.
func hardening() []string {
	return []string{
		"-c", "core.quotepath=true",
		"-c", "diff.noprefix=false",
		"-c", "diff.mnemonicPrefix=false",
		"-c", "diff.relative=false",
		"-c", "color.ui=never",
		"--no-pager",
	}
}

// command builds a git call in dir. Stderr is left unset, so git's messages,
// which can quote refs and paths, go nowhere.
func command(ctx context.Context, dir string, args ...string) *exec.Cmd {
	//nolint:gosec // G204: the binary is fixed; every argument is a constant flag or a validated object ID.
	cmd := exec.CommandContext(ctx, "git", append(hardening(), args...)...)
	cmd.Dir = dir
	// No credential prompt can hang a scan, no optional lock can disturb a
	// repository in use, and refs/replace cannot swap one object for another.
	cmd.Env = append(cmd.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_OPTIONAL_LOCKS=0", "GIT_NO_REPLACE_OBJECTS=1")
	cmd.WaitDelay = waitDelay

	return cmd
}

// output runs a git call and returns its stdout. Past limit it kills git and
// fails with ErrTooLarge: reading through a pipe, instead of capping a
// buffer, means a capped call never blocks git on a full pipe.
func output(ctx context.Context, dir string, limit int64, args ...string) ([]byte, error) {
	cmd := command(ctx, dir, args...)

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrGit, err)
	}

	if err := cmd.Start(); err != nil {
		// The error names the directory and the binary; keep it out.
		return nil, ctxOr(ctx, ErrGit)
	}

	data, readErr := io.ReadAll(io.LimitReader(stdout, limit+1))
	if int64(len(data)) > limit {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()

		return nil, ErrTooLarge
	}

	waitErr := cmd.Wait()

	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, fmt.Errorf("git: %w", ctxErr)
	}

	if waitErr != nil {
		return nil, fmt.Errorf("%w: %w", ErrGit, waitErr)
	}

	if readErr != nil {
		return nil, fmt.Errorf("%w: %w", ErrGit, readErr)
	}

	return data, nil
}

// exitCode is git's exit status, or -1 when err is not an exit.
func exitCode(err error) int {
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode()
	}

	return -1
}

// ctxOr prefers the context's error: a killed git shows up as a broken pipe,
// which would hide that the scan timed out.
func ctxOr(ctx context.Context, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return fmt.Errorf("git: %w", ctxErr)
	}

	return err
}
