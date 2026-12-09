package app

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// TestReadHostile holds the no-follow read to the same answers on every
// platform: a regular file is read, a file over the limit, a directory and a
// symlink are refused.
func TestReadHostile(t *testing.T) {
	t.Parallel()

	const limit = 8

	dir := t.TempDir()
	small := filepath.Join(dir, "small")
	big := filepath.Join(dir, "big")
	check(t, os.WriteFile(small, []byte("12345678"), 0o600))
	check(t, os.WriteFile(big, []byte("123456789"), 0o600))

	link := filepath.Join(dir, "link")
	linked := os.Symlink(small, link) == nil

	tests := []struct {
		name     string
		path     string
		needLink bool
		want     []byte
		wantErr  error
	}{
		{name: "regular file", path: small, want: []byte("12345678")},
		{name: "too large", path: big, wantErr: errTooLarge},
		{name: "directory", path: dir, wantErr: errNotRegular},
		{name: "missing", path: filepath.Join(dir, "none"), wantErr: os.ErrNotExist},
		// A character device: /dev/null on Unix, NUL (not a disk file) on Windows.
		{name: "device", path: os.DevNull, wantErr: errNotRegular},
		{name: "symlink", path: link, needLink: true, wantErr: errAny},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if tc.needLink && !linked {
				t.Skip("this user may not create symlinks here")
			}

			got, err := readHostile(tc.path, limit)
			if !errMatches(tc.wantErr, err) {
				t.Fatalf("readHostile() error = %v, want %v", err, tc.wantErr)
			}

			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("readHostile() data (-want +got):\n%s", diff)
			}
		})
	}
}

// The path must not reach the error: it can come from a pull request's job.
func TestReadHostilePathless(t *testing.T) {
	t.Parallel()

	missing := filepath.Join(t.TempDir(), "secret-name")

	_, err := readHostile(missing, 1)
	if err == nil {
		t.Fatal("readHostile() of a missing file returned no error")
	}

	var pe *os.PathError
	if errors.As(err, &pe) {
		t.Errorf("readHostile() error carries the path: %v", err)
	}
}
