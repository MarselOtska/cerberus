package bench

import (
	"context"
	"errors"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
)

// TestD11Check runs scripts/d11-check.sh, the check CI and `just d11` run:
// a change under internal/reason/prompt/ needs a change to bench/RESULTS.md
// and to a results file under bench/results/ in the same range (D11).
func TestD11Check(t *testing.T) {
	t.Parallel()

	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not on PATH")
	}

	script, err := filepath.Abs(filepath.Join("..", "scripts", "d11-check.sh"))
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		head []File
		want int
		drop string
	}{
		// git diff follows renames by default and would list only the new
		// name, outside internal/reason/prompt/, so the move slipped past.
		{"prompt renamed away", []File{{Path: "internal/reason/system.md", Data: []byte("old\n")}}, 1, "internal/reason/prompt/system.md"},
		{"no prompt change", []File{{Path: "README.md", Data: []byte("b\n")}}, 0, ""},
		{"prompt, results and json", []File{
			{Path: "internal/reason/prompt/system.md", Data: []byte("new\n")},
			{Path: "bench/RESULTS.md", Data: []byte("new\n")},
			{Path: "bench/results/deterministic.json", Data: []byte("{\"new\": 1}\n")},
		}, 0, ""},
		{"prompt, results and a new results file", []File{
			{Path: "internal/reason/prompt/system.md", Data: []byte("new\n")},
			{Path: "bench/RESULTS.md", Data: []byte("new\n")},
			{Path: "bench/results/model.json", Data: []byte("{}\n")},
		}, 0, ""},
		// RESULTS.md alone can be edited by hand; the JSON is what a run writes.
		{"prompt and RESULTS.md only", []File{
			{Path: "internal/reason/prompt/system.md", Data: []byte("new\n")},
			{Path: "bench/RESULTS.md", Data: []byte("new\n")},
		}, 1, ""},
		{"prompt, results and a non-json file", []File{
			{Path: "internal/reason/prompt/system.md", Data: []byte("new\n")},
			{Path: "bench/RESULTS.md", Data: []byte("new\n")},
			{Path: "bench/results/notes.txt", Data: []byte("x\n")},
		}, 1, ""},
		{"prompt without results", []File{{Path: "internal/reason/prompt/system.md", Data: []byte("new\n")}}, 1, ""},
		{"prompt and other bench file", []File{
			{Path: "internal/reason/prompt/system.md", Data: []byte("new\n")},
			{Path: "bench/results/deterministic.json", Data: []byte("{}\n")},
		}, 1, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			base := []File{
				{Path: "README.md", Data: []byte("a\n")},
				{Path: "internal/reason/prompt/system.md", Data: []byte("old\n")},
				{Path: "bench/RESULTS.md", Data: []byte("old\n")},
				{Path: "bench/results/deterministic.json", Data: []byte("{}\n")},
			}

			dir := t.TempDir()
			if err := buildRepo(context.Background(), dir, Archive{Base: base, Head: without(overlay(base, tc.head), tc.drop), Commit: "change\n"}); err != nil {
				t.Fatal(err)
			}

			if got, out := runD11(t, dir, script); got != tc.want {
				t.Errorf("d11-check.sh exited %d, want %d; output:\n%s", got, tc.want, out)
			}
		})
	}
}

// overlay is base with each of changes replacing the file at its path, or added.
func overlay(base, changes []File) []File {
	out := append([]File{}, base...)

	for _, f := range changes {
		i := slices.IndexFunc(out, func(g File) bool { return g.Path == f.Path })
		if i < 0 {
			out = append(out, f)

			continue
		}

		out[i] = f
	}

	return out
}

// without is files less the one at path p.
func without(files []File, p string) []File {
	return slices.DeleteFunc(files, func(f File) bool { return f.Path == p })
}

// runD11 runs the script in dir on main...change and returns its exit code.
func runD11(t *testing.T, dir, script string) (int, []byte) {
	t.Helper()

	cmd := exec.Command("sh", script, branchBase, branchHead) //nolint:gosec // G204: the repository's own script, on a test repository.
	cmd.Dir = dir

	out, err := cmd.CombinedOutput()

	var exitErr *exec.ExitError

	switch {
	case errors.As(err, &exitErr):
		return exitErr.ExitCode(), out
	case err != nil:
		t.Fatal(err)
	}

	return 0, out
}
