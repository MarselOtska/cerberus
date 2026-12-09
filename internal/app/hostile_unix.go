//go:build !windows

package app

import (
	"io"
	"os"
	"syscall"
)

// readHostile reads a file another job wrote: a regular file, not a symlink,
// at most limit bytes. O_NOFOLLOW refuses a symlink at the path and
// O_NONBLOCK keeps a FIFO from blocking the open.
func readHostile(path string, limit int64) ([]byte, error) {
	//nolint:gosec // G304: the path is the caller's flag.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, pathless(err)
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return nil, pathless(err)
	}

	if !info.Mode().IsRegular() {
		return nil, errNotRegular
	}

	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, pathless(err)
	}

	if int64(len(data)) > limit {
		return nil, errTooLarge
	}

	return data, nil
}
