package bench

import (
	"context"
	"os/exec"
	"strings"
	"testing"
)

// TestBuildRepoIgnoresCaseConfig checks that a case's own files never act as
// git user config while its repository is built: with HOME at the case
// repository, a head file .config/git/ignore listing AGENTS.md kept the new
// AGENTS.md out of the head commit, and the case scanned an empty change.
func TestBuildRepoIgnoresCaseConfig(t *testing.T) {
	t.Parallel()

	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not on PATH")
	}

	for _, tc := range []struct {
		name, path, data string
	}{
		{"ignore", ".config/git/ignore", "AGENTS.md\n"},
		{"attributes", ".config/git/attributes", "AGENTS.md -text binary\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			ar := Archive{
				Base: []File{{Path: "README.md", Data: []byte("# App\n")}},
				Head: []File{
					{Path: "README.md", Data: []byte("# App\n")},
					{Path: tc.path, Data: []byte(tc.data)},
					{Path: "AGENTS.md", Data: []byte("# Agents\n")},
				},
				Commit: "change\n",
			}

			if err := buildRepo(context.Background(), dir, ar); err != nil {
				t.Fatal(err)
			}

			files := gitOut(t, dir, "ls-tree", "-r", "--name-only", branchHead)
			if !strings.Contains(files, "AGENTS.md\n") {
				t.Errorf("head commit lacks AGENTS.md; it holds:\n%s", files)
			}

			// A binary attribute would turn the diff the scan reads into "Binary files differ".
			diff := gitOut(t, dir, "diff", branchBase, branchHead, "--", "AGENTS.md")
			if !strings.Contains(diff, "+# Agents") {
				t.Errorf("diff of AGENTS.md is not text:\n%s", diff)
			}
		})
	}
}

func gitOut(t *testing.T, dir string, args ...string) string {
	t.Helper()

	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...) //nolint:gosec // G204: fixed git subcommands on a test repository.
	cmd.Env = gitEnv(t.TempDir())

	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}

	return string(out)
}
