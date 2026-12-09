package app

import "errors"

// mkfifo has no Windows counterpart; TestReadTrace skips there.
func mkfifo(string) error { return errors.ErrUnsupported }
