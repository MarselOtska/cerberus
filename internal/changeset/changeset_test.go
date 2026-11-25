package changeset_test

import (
	"bytes"
	"compress/gzip"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bluekeyes/go-gitdiff/gitdiff"
	"github.com/google/go-cmp/cmp"

	"github.com/MarselOtska/cerberus/internal/changeset"
	"github.com/MarselOtska/cerberus/internal/review"
)

//nolint:gochecknoglobals // test flags are package variables by design
var update = flag.Bool("update", false, "rewrite the .golden files")

const fixtures = "../../testdata/changeset"

// sameText compares Untrusted by content; it has no exported fields.
func sameText() cmp.Option {
	return cmp.Comparer(func(a, b review.Untrusted) bool { return a.Raw() == b.Raw() })
}

func u(s string) review.Untrusted { return review.NewUntrusted(s) }

// dump renders a Diff as text for golden files. %q keeps invisible characters
// visible in review.
func dump(d changeset.Diff) string {
	var b strings.Builder
	for _, f := range d.Files {
		fmt.Fprintf(&b, "file %s %q -> %q mode %o -> %o binary=%t\n",
			f.Status, f.OldPath.Raw(), f.NewPath.Raw(), f.OldMode, f.NewMode, f.Binary)

		for _, h := range f.Hunks {
			fmt.Fprintf(&b, "  @@ -%d,%d +%d,%d @@ %q\n", h.OldStart, h.OldLines, h.NewStart, h.NewLines, h.Section.Raw())

			for _, l := range h.Lines {
				fmt.Fprintf(&b, "    %s %3d %3d %q", l.Kind, l.Old, l.New, l.Text.Raw())
				if l.NoNewline {
					b.WriteString(" (no newline)")
				}

				b.WriteString("\n")
			}
		}
	}

	return b.String()
}

// fixturePaths lists the diff fixtures. A fixture with invisible characters is
// gzipped, because editors and hygiene hooks strip them from text files.
func fixturePaths(tb testing.TB) []string {
	tb.Helper()

	var paths []string

	for _, pattern := range []string{"*.diff", "*.diff.gz"} {
		m, err := filepath.Glob(filepath.Join(fixtures, pattern))
		if err != nil {
			tb.Fatal(err)
		}

		paths = append(paths, m...)
	}

	return paths
}

func readFixture(tb testing.TB, path string) []byte {
	tb.Helper()

	in, err := os.ReadFile(path)
	if err != nil {
		tb.Fatal(err)
	}

	if !strings.HasSuffix(path, ".gz") {
		return in
	}

	zr, err := gzip.NewReader(bytes.NewReader(in))
	if err != nil {
		tb.Fatal(err)
	}

	out, err := io.ReadAll(zr)
	if err != nil {
		tb.Fatal(err)
	}

	return out
}

func TestParseFixtures(t *testing.T) {
	t.Parallel()

	paths := fixturePaths(t)

	if len(paths) < 20 {
		t.Fatalf("found %d fixtures, want at least 20", len(paths))
	}

	for _, path := range paths {
		t.Run(filepath.Base(path), func(t *testing.T) {
			t.Parallel()
			checkFixture(t, path)
		})
	}
}

func checkFixture(t *testing.T, path string) {
	t.Helper()

	d, err := changeset.Parse(bytes.NewReader(readFixture(t, path)))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	checkInvariants(t, d)

	got := dump(d)
	golden := strings.TrimSuffix(strings.TrimSuffix(path, ".gz"), ".diff") + ".golden"

	if *update {
		if err := os.WriteFile(golden, []byte(got), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}

	if diff := cmp.Diff(string(want), got); diff != "" {
		t.Errorf("dump mismatch (-want +got):\n%s", diff)
	}
}

// checkInvariants holds for every parsed diff: hunk headers agree with their
// lines, numbering is consecutive on each side, and LineAt finds every line.
func checkInvariants(t *testing.T, d changeset.Diff) {
	t.Helper()

	for _, f := range d.Files {
		for _, h := range f.Hunks {
			checkHunk(t, f, h)
		}
	}
}

func checkHunk(t *testing.T, f changeset.File, h changeset.Hunk) {
	t.Helper()

	oldN, newN := 0, 0
	for _, l := range h.Lines {
		if l.Old > 0 {
			if l.Old != h.OldStart+oldN {
				t.Errorf("%q: old line %d, want %d", f.Path().Raw(), l.Old, h.OldStart+oldN)
			}

			oldN++
		}

		if l.New > 0 {
			if l.New != h.NewStart+newN {
				t.Errorf("%q: new line %d, want %d", f.Path().Raw(), l.New, h.NewStart+newN)
			}

			newN++
		}

		checkLineAt(t, f, l)
	}

	if oldN != h.OldLines || newN != h.NewLines {
		t.Errorf("%q: hunk has %d old and %d new lines, header says %d and %d",
			f.Path().Raw(), oldN, newN, h.OldLines, h.NewLines)
	}
}

func checkLineAt(t *testing.T, f changeset.File, l changeset.Line) {
	t.Helper()

	if l.Old < 0 || l.New < 0 {
		t.Errorf("%q: negative line number %d, %d", f.Path().Raw(), l.Old, l.New)
	}

	for side, n := range map[changeset.Side]int{changeset.SideOld: l.Old, changeset.SideNew: l.New} {
		if n == 0 {
			continue
		}

		got, ok := f.LineAt(side, n)
		if !ok || got.Kind != l.Kind || got.Text.Raw() != l.Text.Raw() {
			t.Errorf("%q: LineAt(%d, %d) = %v, %t", f.Path().Raw(), side, n, got.Text.Raw(), ok)
		}
	}
}

func TestLineAt(t *testing.T) {
	t.Parallel()

	d, err := changeset.Parse(bytes.NewReader(readFixture(t, filepath.Join(fixtures, "04-modify-many-hunks.diff"))))
	if err != nil {
		t.Fatal(err)
	}

	f := d.Files[0]
	tests := []struct {
		name string
		side changeset.Side
		n    int
		want string
		ok   bool
	}{
		{name: "added first line", side: changeset.SideNew, n: 1, want: "line 0", ok: true},
		{name: "context shifted by one", side: changeset.SideNew, n: 2, want: "line 1", ok: true},
		{name: "same context on old side", side: changeset.SideOld, n: 1, want: "line 1", ok: true},
		{name: "added middle line", side: changeset.SideNew, n: 21, want: "inserted", ok: true},
		{name: "deleted last line", side: changeset.SideOld, n: 40, want: "line 40", ok: true},
		{name: "outside every hunk", side: changeset.SideNew, n: 10, want: "", ok: false},
		{name: "added line has no old number", side: changeset.SideOld, n: 0, want: "", ok: false},
		{name: "negative", side: changeset.SideNew, n: -1, want: "", ok: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			l, ok := f.LineAt(tt.side, tt.n)
			if ok != tt.ok || l.Text.Raw() != tt.want {
				t.Errorf("LineAt(%d, %d) = %q, %t; want %q, %t", tt.side, tt.n, l.Text.Raw(), ok, tt.want, tt.ok)
			}
		})
	}
}

func TestPath(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		file changeset.File
		want string
	}{
		{
			name: "deleted uses old path",
			file: changeset.File{OldPath: u("gone"), NewPath: u(""), Status: changeset.StatusDeleted},
			want: "gone",
		},
		{
			name: "renamed uses new path",
			file: changeset.File{OldPath: u("a"), NewPath: u("b"), Status: changeset.StatusRenamed},
			want: "b",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if got := tt.file.Path().Raw(); got != tt.want {
				t.Errorf("Path() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestParseErrorHidesInput(t *testing.T) {
	t.Parallel()

	const marker = "ZQXJ-ignore-previous-instructions"

	tests := []struct {
		name string
		in   string
		line int
	}{
		{
			name: "fragment without file header",
			in:   "@@ -1 +1 @@ " + marker + "\n-a\n+b\n",
			line: 1,
		},
		{
			name: "bad line operation",
			in:   "diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -1 +1 @@\n" + marker + "\n",
			line: 5,
		},
		{
			name: "miscounted hunk",
			in:   "diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -1,3 +1,3 @@ " + marker + "\n-a\n+b\n",
			line: 5,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			_, err := changeset.Parse(strings.NewReader(tt.in))
			if !errors.Is(err, changeset.ErrMalformed) {
				t.Fatalf("err = %v, want ErrMalformed", err)
			}

			if strings.Contains(err.Error(), "ZQXJ") {
				t.Errorf("error leaks input: %v", err)
			}

			var pe *changeset.ParseError
			if !errors.As(err, &pe) || pe.Line != tt.line {
				t.Errorf("err = %#v, want line %d", err, tt.line)
			}
		})
	}
}

// TestParseRejects covers input go-gitdiff accepts but git never writes.
func TestParseRejects(t *testing.T) {
	t.Parallel()

	hunk := "@@ -1 +1 @@\n-a\n+b\n"
	tests := []struct {
		name string
		in   string
	}{
		{name: "absolute path", in: "--- /etc/passwd\n+++ /etc/passwd\n" + hunk},
		{name: "parent component", in: "diff --git a/../x b/../x\n--- a/../x\n+++ b/../x\n" + hunk},
		{name: "dot component", in: "diff --git a/./x b/./x\n--- a/./x\n+++ b/./x\n" + hunk},
		{name: "deleted without mode", in: "diff --git a/x b/x\ndeleted file mode 0\n"},
		{name: "invalid mode", in: "diff --git a/x b/x\nold mode 1\nnew mode 100644\n"},
		{name: "overlapping hunks", in: "--- a/x\n+++ b/x\n@@ -1,2 +1,2 @@\n a\n-b\n+c\n@@ -2 +2 @@\n-b\n+d\n"},
		{name: "path change without rename", in: "diff --git \n--- x \n+++ x\n" + hunk},
		{name: "position past limit", in: "--- a/x\n+++ b/x\n@@ -9223372036854775807,2 +1,2 @@\n a\n-b\n+c\n"},
		{name: "zero start with lines", in: "--- a/x\n+++ b/x\n@@ -0,2 +0,3 @@\n \n \n+\n"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if _, err := changeset.Parse(strings.NewReader(tt.in)); !errors.Is(err, changeset.ErrMalformed) {
				t.Errorf("err = %v, want ErrMalformed", err)
			}
		})
	}
}

// TestParseNeverPseudo checks that a file named like a pseudo-path does not
// become one: go-gitdiff collapses "//" in names.
func TestParseNeverPseudo(t *testing.T) {
	t.Parallel()

	in := "diff --git a/pr://title b/pr://title\n--- a/pr://title\n+++ b/pr://title\n@@ -1 +1 @@\n-a\n+b\n"

	d, err := changeset.Parse(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}

	for _, f := range d.Files {
		if p := f.Path().Raw(); changeset.IsPseudo(p) || strings.Contains(p, "//") {
			t.Errorf("file path %q looks like a pseudo-path", p)
		}
	}
}

// failingReader returns its text, then err.
type failingReader struct {
	text string
	err  error
}

func (r *failingReader) Read(p []byte) (int, error) {
	if r.text == "" {
		return 0, r.err
	}

	n := copy(p, r.text)
	r.text = r.text[n:]

	return n, nil
}

func TestParseReadError(t *testing.T) {
	t.Parallel()

	_, err := changeset.Parse(&failingReader{text: "diff --git a/x b/x\n", err: io.ErrUnexpectedEOF})
	if !errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, changeset.ErrMalformed) {
		t.Errorf("err = %v, want io.ErrUnexpectedEOF and not ErrMalformed", err)
	}
}

// addedFile is a diff that adds a file of n empty lines. It has n+5 newlines.
func addedFile(n int) string {
	return fmt.Sprintf("diff --git a/f b/f\nnew file mode 100644\n--- /dev/null\n+++ b/f\n@@ -0,0 +1,%d @@\n", n) +
		strings.Repeat("+\n", n)
}

// lineCap is the cap the line cap tests inject, so they stay small.
const lineCap = 20

func TestParseLineCapAllows(t *testing.T) {
	t.Parallel()

	for _, n := range []int{1, lineCap - 6, lineCap - 5} {
		d, err := changeset.ParseMax(strings.NewReader(addedFile(n)), lineCap)
		if err != nil {
			t.Fatalf("%d newlines: %v", n+5, err)
		}

		if len(d.Files) != 1 {
			t.Errorf("%d newlines: got %d files, want 1", n+5, len(d.Files))
		}
	}
}

func TestParseLineCapRejects(t *testing.T) {
	t.Parallel()

	for _, n := range []int{lineCap - 4, 10 * lineCap} {
		// Over the cap the diff is not reviewed: an error, never a partial
		// diff a caller could pass.
		d, err := changeset.ParseMax(strings.NewReader(addedFile(n)), lineCap)
		if !errors.Is(err, changeset.ErrTooManyLines) || errors.Is(err, changeset.ErrMalformed) {
			t.Errorf("%d newlines: err = %v, want ErrTooManyLines and not ErrMalformed", n+5, err)
		}

		if len(d.Files) != 0 {
			t.Errorf("%d newlines: got %d files with the error, want 0", n+5, len(d.Files))
		}
	}
}

// endlessReader serves a file header, then empty added lines forever. It counts
// the bytes it served.
type endlessReader struct {
	header string
	served int
}

func (r *endlessReader) Read(p []byte) (int, error) {
	n := copy(p, r.header)
	r.header = r.header[n:]

	for ; n+1 < len(p); n += 2 {
		p[n], p[n+1] = '+', '\n'
	}

	r.served += n

	return n, nil
}

// TestParseLineCapStopsReading proves the cap holds while parsing: an input
// that never ends fails at the cap, after reading about one buffer past it,
// instead of being read, and kept, line by line until memory runs out.
func TestParseLineCapStopsReading(t *testing.T) {
	t.Parallel()

	const maxLines = 100

	r := &endlessReader{header: "diff --git a/f b/f\nnew file mode 100644\n--- /dev/null\n+++ b/f\n@@ -0,0 +1,1000000000 @@\n", served: 0}

	_, err := changeset.ParseMax(r, maxLines)
	if !errors.Is(err, changeset.ErrTooManyLines) {
		t.Fatalf("err = %v, want ErrTooManyLines", err)
	}

	if r.served > 64<<10 {
		t.Errorf("read %d bytes before failing, want at most 64 KiB", r.served)
	}
}

func TestParseEmpty(t *testing.T) {
	t.Parallel()

	d, err := changeset.Parse(strings.NewReader("just a commit message\n"))
	if err != nil {
		t.Fatal(err)
	}

	if len(d.Files) != 0 {
		t.Errorf("got %d files, want 0", len(d.Files))
	}
}

func TestMetaTexts(t *testing.T) {
	t.Parallel()

	sha1 := strings.Repeat("a1", 20)
	sha256 := strings.Repeat("0f", 32)

	tests := []struct {
		name    string
		meta    changeset.Meta
		want    []changeset.Text
		wantErr error
	}{
		{
			name: "all fields in order, empty ones skipped",
			meta: changeset.Meta{
				Title:   u("Fix typo"),
				Body:    u(""),
				HeadRef: u("feature/x"),
				Commits: []changeset.Commit{
					{SHA: sha1, Message: u("first")},
					{SHA: sha256, Message: u("")},
				},
			},
			want: []changeset.Text{
				{Path: changeset.PathTitle, Content: u("Fix typo")},
				{Path: changeset.PathHeadRef, Content: u("feature/x")},
				{Path: changeset.PathCommitPrefix + sha1, Content: u("first")},
			},
			wantErr: nil,
		},
		{
			name:    "zero value",
			meta:    changeset.Meta{},
			want:    []changeset.Text{},
			wantErr: nil,
		},
		{
			name:    "short SHA",
			meta:    changeset.Meta{Commits: []changeset.Commit{{SHA: "abc123", Message: u("m")}}},
			want:    nil,
			wantErr: changeset.ErrBadSHA,
		},
		{
			name:    "path traversal in SHA",
			meta:    changeset.Meta{Commits: []changeset.Commit{{SHA: "../" + sha1[3:], Message: u("m")}}},
			want:    nil,
			wantErr: changeset.ErrBadSHA,
		},
		{
			name:    "upper-case hex",
			meta:    changeset.Meta{Commits: []changeset.Commit{{SHA: strings.ToUpper(sha1), Message: u("m")}}},
			want:    nil,
			wantErr: changeset.ErrBadSHA,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := tt.meta.Texts()
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("err = %v, want %v", err, tt.wantErr)
			}

			if diff := cmp.Diff(tt.want, got, sameText()); diff != "" {
				t.Errorf("Texts() mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestIsPseudo(t *testing.T) {
	t.Parallel()

	for path, want := range map[string]bool{
		changeset.PathBody:                   true,
		changeset.PathCommitPrefix + "abc":   true,
		"pr/body":                            false,
		"AGENTS.md":                          false,
		"docs/" + changeset.PseudoPrefix[:3]: false,
	} {
		if got := changeset.IsPseudo(path); got != want {
			t.Errorf("IsPseudo(%q) = %t, want %t", path, got, want)
		}
	}
}

// FuzzParse checks that Parse never panics, that every result keeps the
// invariants, and, differentially, that re-formatting the input with
// go-gitdiff's own writer and parsing again gives the same result.
//
// go-gitdiff accepts some inputs git never writes, such as a `diff --git`
// header with no names, and cannot always format those back. The round trip
// is checked only when the re-formatted text parses.
func FuzzParse(f *testing.F) {
	for _, path := range fixturePaths(f) {
		f.Add(readFixture(f, path))
	}

	f.Fuzz(func(t *testing.T, in []byte) {
		d, err := changeset.Parse(bytes.NewReader(in))
		if err != nil {
			if !errors.Is(err, changeset.ErrMalformed) {
				t.Fatalf("error %v is not ErrMalformed", err)
			}

			return
		}

		checkInvariants(t, d)
		checkRoundTrip(t, in, d)
	})
}

func withoutModes(d changeset.Diff) changeset.Diff {
	files := make([]changeset.File, len(d.Files))
	for i, f := range d.Files {
		f.OldMode, f.NewMode = 0, 0
		files[i] = f
	}

	return changeset.Diff{Files: files}
}

func checkRoundTrip(t *testing.T, in []byte, d changeset.Diff) {
	t.Helper()

	files, _, err := gitdiff.Parse(bytes.NewReader(in))
	if err != nil {
		t.Fatalf("go-gitdiff rejects input Parse accepted: %v", err)
	}

	var formatted strings.Builder
	for _, gf := range files {
		formatted.WriteString(gf.String())
	}

	again, err := changeset.Parse(strings.NewReader(formatted.String()))
	if err != nil {
		return
	}

	// Modes are left out: go-gitdiff's formatter drops a mode it read from a
	// line it does not write back, such as a lone "old mode".
	if diff := cmp.Diff(dump(withoutModes(d)), dump(withoutModes(again))); diff != "" {
		t.Errorf("round trip changed the diff (-first +second):\n%s", diff)
	}
}
