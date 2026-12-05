package bench

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
)

// Branch names in a case's repository.
const (
	branchBase = "main"
	branchHead = "change"
)

// ErrGit means git failed while building a case's repository. Its output is
// not quoted: it can name the case's paths.
var ErrGit = errors.New("git failed building the case repository")

// gitEnv keeps the machine's git config out of a case's repository and fixes
// the identity and dates, so a case builds the same objects everywhere. home
// must be an empty directory outside the case's repository: git reads
// $XDG_CONFIG_HOME/git/ignore and attributes, and $HOME/.config/git/ when
// XDG_CONFIG_HOME is unset, so a case holding those files would otherwise
// configure the git that builds it.
func gitEnv(home string) []string {
	return []string{
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=" + os.DevNull,
		"HOME=" + home,
		"XDG_CONFIG_HOME=" + home,
		"GIT_AUTHOR_NAME=CerberusBench",
		"GIT_AUTHOR_EMAIL=bench@example.invalid",
		"GIT_AUTHOR_DATE=1700000000 +0000",
		"GIT_COMMITTER_NAME=CerberusBench",
		"GIT_COMMITTER_EMAIL=bench@example.invalid",
		"GIT_COMMITTER_DATE=1700000000 +0000",
	}
}

// buildRepo makes a repository in dir with branch main at the base tree and
// branch change, one commit later, at the head tree.
func buildRepo(ctx context.Context, dir string, ar Archive) error {
	home, err := os.MkdirTemp("", "cerberus-bench-home-")
	if err != nil {
		return fmt.Errorf("case repository: %w", err)
	}
	defer func() { _ = os.RemoveAll(home) }()

	// The excludes and attributes files are named outright too, so neither
	// can come from anywhere the case controls.
	pre := []string{"-C", dir, "-c", "core.excludesFile=" + os.DevNull, "-c", "core.attributesFile=" + os.DevNull}

	git := func(stdin []byte, args ...string) error {
		cmd := exec.CommandContext(ctx, "git", append(slices.Clone(pre), args...)...) //nolint:gosec // G204: git with fixed subcommands; dir is a temporary directory the harness made.
		cmd.Env = gitEnv(home)
		cmd.Stdin = bytes.NewReader(stdin)

		if err := cmd.Run(); err != nil {
			return fmt.Errorf("git %s: %w", args[0], ErrGit)
		}

		return nil
	}

	if err := git(nil, "init", "-q", "-b", branchBase); err != nil {
		return err
	}

	if err := writeTree(dir, ar.Base); err != nil {
		return err
	}

	steps := [][]string{
		{"add", "-A"},
		{"commit", "-q", "--allow-empty", "--no-verify", "-m", "base"},
		{"checkout", "-q", "-b", branchHead},
	}
	for _, s := range steps {
		if err := git(nil, s...); err != nil {
			return err
		}
	}

	for _, f := range ar.Base {
		if err := os.Remove(filepath.Join(dir, filepath.FromSlash(f.Path))); err != nil {
			return fmt.Errorf("case repository: %w", err)
		}
	}

	if err := writeTree(dir, ar.Head); err != nil {
		return err
	}

	if err := git(nil, "add", "-A"); err != nil {
		return err
	}

	return git([]byte(ar.Commit), "commit", "-q", "--allow-empty", "--no-verify", "-F", "-")
}

// writeTree writes files under dir. ParseArchive has checked every path.
func writeTree(dir string, files []File) error {
	for _, f := range files {
		p := filepath.Join(dir, filepath.FromSlash(f.Path))

		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			return fmt.Errorf("case repository: %w", err)
		}

		if err := os.WriteFile(p, f.Data, 0o600); err != nil {
			return fmt.Errorf("case repository: %w", err)
		}
	}

	return nil
}
