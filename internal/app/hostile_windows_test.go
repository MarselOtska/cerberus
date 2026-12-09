package app

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// A junction is a reparse point any user can create, so unlike the symlink
// case in TestReadHostile it never skips: the Windows job always checks that
// readHostile opens a reparse point as itself and refuses it.
func TestReadHostileJunction(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	link := filepath.Join(dir, "junction")
	check(t, os.Mkdir(target, 0o700))
	//nolint:gosec // G204: the paths are the test's own temporary directory.
	check(t, exec.Command("cmd", "/c", "mklink", "/J", link, target).Run())

	got, err := readHostile(link, 8)
	if !errMatches(errNotRegular, err) {
		t.Fatalf("readHostile(junction) error = %v, want %v", err, errNotRegular)
	}
	if got != nil {
		t.Errorf("readHostile(junction) data = %q, want nil", got)
	}
}
