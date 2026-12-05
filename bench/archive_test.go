package bench

import (
	"errors"
	"testing"

	"github.com/google/go-cmp/cmp"
)

func TestParseArchive(t *testing.T) {
	t.Parallel()

	src := "Free text before the first file is a comment.\n" +
		"-- base/AGENTS.md --\n# Agents\n" +
		"-- head/AGENTS.md --\n# Agents\nSee docs/a.png.\n" +
		"-- head/docs/a.png.b64 --\naGk=\n" +
		"-- commit --\nadd docs\n"

	got, err := ParseArchive([]byte(src))
	if err != nil {
		t.Fatal(err)
	}

	want := Archive{
		Base:   []File{{Path: "AGENTS.md", Data: []byte("# Agents\n")}},
		Head:   []File{{Path: "AGENTS.md", Data: []byte("# Agents\nSee docs/a.png.\n")}, {Path: "docs/a.png", Data: []byte("hi")}},
		Commit: "add docs\n",
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("ParseArchive (-want +got):\n%s", diff)
	}

	// Without a commit section the head commit gets a fixed message.
	noCommit, err := ParseArchive([]byte("-- head/a.txt --\nx\n"))
	if err != nil {
		t.Fatal(err)
	}

	if noCommit.Commit != defaultCommit {
		t.Errorf("commit = %q, want %q", noCommit.Commit, defaultCommit)
	}
}

func TestParseArchiveRefuses(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		src  string
	}{
		{"no files", "only a comment\n"},
		{"no side", "-- AGENTS.md --\nx\n"},
		{"unknown side", "-- tail/AGENTS.md --\nx\n"},
		{"empty path", "-- head/ --\nx\n"},
		{"absolute", "-- head//etc/passwd --\nx\n"},
		{"dot dot", "-- head/a/../b --\nx\n"},
		{"dot", "-- head/./b --\nx\n"},
		{"empty segment", "-- head/a//b --\nx\n"},
		{"backslash", "-- head/a\\b --\nx\n"},
		{"git dir", "-- head/.git/config --\nx\n"},
		{"git dir case", "-- head/sub/.GIT/hooks/x --\nx\n"},
		{"control", "-- head/a\tb --\nx\n"},
		{"duplicate", "-- head/a --\nx\n-- head/a --\ny\n"},
		{"duplicate after decode", "-- head/a --\nx\n-- head/a.b64 --\neQ==\n"},
		{"file and dir", "-- head/a --\nx\n-- head/a/b --\ny\n"},
		{"file and dir apart", "-- head/a --\nx\n-- head/a-x --\nz\n-- head/a/b --\ny\n"},
		{"dir and file", "-- base/a/b --\nx\n-- base/a --\ny\n"},
		{"bad base64", "-- head/a.b64 --\n***\n"},
		{"two commits", "-- head/a --\nx\n-- commit --\na\n-- commit --\nb\n"},
		{"empty commit", "-- head/a --\nx\n-- commit --\n"},
		{"too large", "-- head/a --\n" + string(make([]byte, maxArchiveBytes))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if _, err := ParseArchive([]byte(tc.src)); !errors.Is(err, ErrArchive) {
				t.Errorf("ParseArchive error = %v, want %v", err, ErrArchive)
			}
		})
	}
}
