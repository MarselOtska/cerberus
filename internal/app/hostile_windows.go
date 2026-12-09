package app

import (
	"fmt"
	"io"
	"os"

	"golang.org/x/sys/windows"
)

// readHostile reads a file another job wrote: a regular file, not a symlink,
// at most limit bytes. Windows has no O_NOFOLLOW, so the file is opened with
// FILE_FLAG_OPEN_REPARSE_POINT, which opens a symlink or junction as itself
// instead of following it, and the handle is refused when it is a reparse
// point, a directory or not a disk file (a named pipe or a device). Opening a
// named pipe does not wait for a writer, so no O_NONBLOCK is needed.
func readHostile(path string, limit int64) ([]byte, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, fmt.Errorf("open: %w", err)
	}

	// FILE_FLAG_BACKUP_SEMANTICS lets a directory open, so it is refused below
	// as not a regular file, as on Unix, rather than with an access error.
	h, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return nil, fmt.Errorf("open: %w", err)
	}

	f := os.NewFile(uintptr(h), "")
	defer func() { _ = f.Close() }()

	kind, err := windows.GetFileType(h)
	if err != nil {
		return nil, fmt.Errorf("file type: %w", err)
	}

	if kind != windows.FILE_TYPE_DISK {
		return nil, errNotRegular
	}

	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return nil, fmt.Errorf("file information: %w", err)
	}

	const notRegular = windows.FILE_ATTRIBUTE_REPARSE_POINT | windows.FILE_ATTRIBUTE_DIRECTORY
	if info.FileAttributes&notRegular != 0 {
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
