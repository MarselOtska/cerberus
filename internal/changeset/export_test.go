package changeset

import "io"

// ParseMax is Parse with a line cap the test picks, so a test can prove the cap
// with a few lines instead of MaxLines of them. It exists only in the test
// binary.
func ParseMax(r io.Reader, maxLines int) (Diff, error) { return parse(r, maxLines) }
