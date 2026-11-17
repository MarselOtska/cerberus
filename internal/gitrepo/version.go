package gitrepo

import (
	"context"
	"os/exec"
	"strconv"
	"strings"
)

// The oldest supported git: rev-parse learned --end-of-options in 2.30, and
// Resolve depends on it to keep a ref from being read as an option.
const (
	minMajor = 2
	minMinor = 30
)

// Version is a git release number.
type Version struct {
	Major, Minor, Patch int
}

// String formats the version as git does, "2.30.1".
func (v Version) String() string {
	return strconv.Itoa(v.Major) + "." + strconv.Itoa(v.Minor) + "." + strconv.Itoa(v.Patch)
}

// Supported reports whether v is 2.30 or newer.
func (v Version) Supported() bool {
	return v.Major > minMajor || (v.Major == minMajor && v.Minor >= minMinor)
}

// GitVersion runs "git version" and parses its output.
func GitVersion(ctx context.Context) (Version, error) {
	if _, err := exec.LookPath("git"); err != nil {
		return Version{}, ErrGitMissing
	}

	out, err := output(ctx, "", smallOutput, "version")
	if err != nil {
		return Version{}, err
	}

	return parseVersion(string(out))
}

// parseVersion reads "git version 2.39.2", allowing vendor suffixes such as
// "2.39.2.windows.1" or "2.39.5 (Apple Git-154)".
func parseVersion(s string) (Version, error) {
	rest, ok := strings.CutPrefix(strings.TrimSpace(s), "git version ")
	if !ok {
		return Version{}, ErrMalformed
	}

	num, _, _ := strings.Cut(rest, " ")
	parts := strings.SplitN(num, ".", 4)

	if len(parts) < 2 {
		return Version{}, ErrMalformed
	}

	major, err1 := strconv.Atoi(parts[0])
	minor, err2 := strconv.Atoi(parts[1])

	if err1 != nil || err2 != nil || major < 0 || minor < 0 {
		return Version{}, ErrMalformed
	}

	patch := 0

	if len(parts) > 2 {
		digits := len(parts[2]) - len(strings.TrimLeft(parts[2], "0123456789"))
		patch, _ = strconv.Atoi(parts[2][:digits])
	}

	return Version{Major: major, Minor: minor, Patch: patch}, nil
}
