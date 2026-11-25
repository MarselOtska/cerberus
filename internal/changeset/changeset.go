// Package changeset turns a pull request into the changes Cerberus reviews:
// the files a unified diff touches, their hunks with old and new line numbers,
// and the PR's own text (title, body, branch, commit messages) as pseudo-files
// under pr://.
//
// Every path and line of text is attacker-controlled, so it is held as
// review.Untrusted. The caller caps the input's size; Parse caps its lines.
package changeset

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"slices"
	"strings"

	"github.com/bluekeyes/go-gitdiff/gitdiff"

	"github.com/MarselOtska/cerberus/internal/review"
)

// Status is what a diff did to a file.
type Status string

// Statuses, named as the GitHub pulls API names them.
const (
	StatusAdded    Status = "added"
	StatusDeleted  Status = "removed"
	StatusModified Status = "modified"
	StatusRenamed  Status = "renamed"
	StatusCopied   Status = "copied"
)

// Kind is the role of a line in a hunk.
type Kind string

// Line kinds, spelled as the diff prefix.
const (
	KindContext Kind = " "
	KindAdded   Kind = "+"
	KindDeleted Kind = "-"
)

// Side picks the old or the new version of a file. GitHub review comments call
// them LEFT and RIGHT.
type Side int

// Sides.
const (
	SideOld Side = iota + 1
	SideNew
)

// Line is one line of a hunk. Old is its line number in the old file and New
// in the new file; each is 0 on the side where the line does not exist.
type Line struct {
	Kind Kind
	Old  int
	New  int
	// Text is the line without its trailing "\n". A "\r" stays.
	Text review.Untrusted
	// NoNewline marks the last line of a file that has no final newline.
	NoNewline bool
}

// Hunk is one @@ block.
type Hunk struct {
	OldStart, OldLines int
	NewStart, NewLines int
	// Section is the text after the closing @@, usually an enclosing function.
	Section review.Untrusted
	Lines   []Line
}

// File is one file in the diff. OldPath is empty for an added file and NewPath
// for a deleted one.
type File struct {
	OldPath, NewPath review.Untrusted
	Status           Status
	OldMode, NewMode fs.FileMode
	// Binary is true when the diff carries no text lines for the file.
	Binary bool
	Hunks  []Hunk
}

// Path is the file's path after the change, or before it for a deleted file.
func (f File) Path() review.Untrusted {
	if f.Status == StatusDeleted {
		return f.OldPath
	}

	return f.NewPath
}

// LineAt returns the line that has number n on the given side, if the diff
// shows it. A line the diff shows is one a review comment can be anchored to.
func (f File) LineAt(side Side, n int) (Line, bool) {
	if n <= 0 {
		return Line{}, false
	}

	for _, h := range f.Hunks {
		for _, l := range h.Lines {
			if (side == SideNew && l.New == n) || (side == SideOld && l.Old == n) {
				return l, true
			}
		}
	}

	return Line{}, false
}

// Diff is a parsed unified diff.
type Diff struct {
	Files []File
}

// ErrMalformed is returned for input that is not a git diff.
var ErrMalformed = errors.New("changeset: malformed diff")

// ParseError says where the input stopped parsing. It holds only a line
// number: the underlying parser's message quotes the input, which the PR author
// controls, so it is dropped.
type ParseError struct {
	Line int
}

func (e *ParseError) Error() string {
	if e.Line > 0 {
		return fmt.Sprintf("%v at line %d", ErrMalformed, e.Line)
	}

	return ErrMalformed.Error()
}

func (e *ParseError) Unwrap() error { return ErrMalformed }

// MaxLines caps the newlines in a diff Parse reads. go-gitdiff keeps a value
// per line, so memory grows with lines, not bytes. A change that adds an 8 MiB
// file of newlines, well under gitrepo.MaxDiffBytes, took `cerberus scan` to a
// peak RSS of 1.46 GB, and a 30 MiB one to 2.65 GB. A diff just under this cap
// peaked at 191 MB. A change with more lines than this is a dump, not code a
// person reviews line by line.
const MaxLines = 1 << 20

// ErrTooManyLines is returned for a diff over MaxLines. The change is not
// reviewed, so the caller must fail, never pass it.
var ErrTooManyLines = errors.New("changeset: diff not reviewed: too many lines")

// Parse reads a git unified diff, as `git diff` or the GitHub diff media type
// produces it. Text before the first file header is ignored. A diff with more
// than MaxLines newlines fails with ErrTooManyLines, before the rest of it is
// read.
func Parse(r io.Reader) (Diff, error) {
	return parse(r, MaxLines)
}

func parse(r io.Reader, maxLines int) (Diff, error) {
	er := &errReader{r: &lineCapReader{r: r, left: maxLines, max: maxLines}, err: nil}

	files, _, err := gitdiff.Parse(er)
	if errors.Is(er.err, ErrTooManyLines) {
		return Diff{}, er.err
	}

	if er.err != nil {
		// A failed read is not a malformed diff. The error comes from the
		// caller's reader, not from the input text.
		return Diff{}, fmt.Errorf("changeset: read diff: %w", er.err)
	}

	if err != nil {
		return Diff{}, parseError(err)
	}

	d := Diff{Files: make([]File, 0, len(files))}
	for _, gf := range files {
		if !valid(gf) {
			return Diff{}, &ParseError{Line: 0}
		}

		d.Files = append(d.Files, convert(gf))
	}

	return d, nil
}

// valid rejects what go-gitdiff accepts but git never writes, where accepting
// it would break an invariant later stages rely on: every shown line has one
// line number per side, and a path is relative and clean, so it cannot leave
// the repository.
func valid(gf *gitdiff.File) bool {
	return validNames(gf) && validModes(gf) && validHunks(gf.TextFragments)
}

func validNames(gf *gitdiff.File) bool {
	if (!gf.IsNew && !validPath(gf.OldName)) || (!gf.IsDelete && !validPath(gf.NewName)) {
		return false
	}

	// Only a rename or a copy changes the path.
	changes := gf.IsNew || gf.IsDelete || gf.IsRename || gf.IsCopy

	return changes || gf.OldName == gf.NewName
}

func validModes(gf *gitdiff.File) bool {
	// Git always writes the mode of an added or deleted file.
	if (gf.IsNew && gf.NewMode == 0) || (gf.IsDelete && gf.OldMode == 0) {
		return false
	}

	return validMode(gf.OldMode) && validMode(gf.NewMode)
}

// validMode accepts no mode, or one of the modes git records for a blob, a
// symlink or a submodule. go-gitdiff stores the octal digits as they are
// written, not as Go permission bits.
func validMode(m fs.FileMode) bool {
	return slices.Contains([]fs.FileMode{0, 0o100644, 0o100755, 0o100664, 0o120000, 0o160000}, m)
}

// validHunks checks that git's order holds: hunks come in order without
// overlap, so a line number names at most one line on each side.
func validHunks(frags []*gitdiff.TextFragment) bool {
	// The highest line numbers given out so far.
	var lastOld, lastNew int64

	for _, frag := range frags {
		if !validHunk(frag) {
			return false
		}

		if (frag.OldLines > 0 && frag.OldPosition <= lastOld) || (frag.NewLines > 0 && frag.NewPosition <= lastNew) {
			return false
		}

		lastOld = max(lastOld, frag.OldPosition+frag.OldLines-1)
		lastNew = max(lastNew, frag.NewPosition+frag.NewLines-1)
	}

	return true
}

// maxLine bounds hunk positions and counts, so position plus count fits an
// int on every platform. No file Cerberus reviews comes near it.
const maxLine = 1 << 30

// validHunk checks that positions and counts are in range, that every counted
// side starts at line 1 or later, and that the body has as many lines as the
// header says.
func validHunk(frag *gitdiff.TextFragment) bool {
	for _, v := range []int64{frag.OldPosition, frag.OldLines, frag.NewPosition, frag.NewLines} {
		if v < 0 || v > maxLine {
			return false
		}
	}

	if (frag.OldLines > 0 && frag.OldPosition < 1) || (frag.NewLines > 0 && frag.NewPosition < 1) {
		return false
	}

	var oldN, newN int64

	for _, gl := range frag.Lines {
		if gl.Op != gitdiff.OpAdd {
			oldN++
		}

		if gl.Op != gitdiff.OpDelete {
			newN++
		}
	}

	return oldN == frag.OldLines && newN == frag.NewLines
}

func validPath(p string) bool {
	if p == "" || strings.HasPrefix(p, "/") || strings.ContainsRune(p, 0) {
		return false
	}

	for part := range strings.SplitSeq(p, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}

	return true
}

// errReader keeps the first read error other than io.EOF, which go-gitdiff
// would otherwise report in the same form as a parse error.
type errReader struct {
	r   io.Reader
	err error
}

func (e *errReader) Read(p []byte) (int, error) {
	n, err := e.r.Read(p)
	if err != nil && !errors.Is(err, io.EOF) && e.err == nil {
		e.err = err
	}

	return n, err //nolint:wrapcheck // go-gitdiff must see io.EOF unwrapped.
}

// lineCapReader fails once more than max newlines have passed through it. It
// counts as it reads, so parsing stops at the cap instead of after building a
// value for every line of the input.
type lineCapReader struct {
	r    io.Reader
	left int
	max  int
}

func (l *lineCapReader) Read(p []byte) (int, error) {
	n, err := l.r.Read(p)

	l.left -= bytes.Count(p[:n], []byte{'\n'})
	if l.left < 0 {
		return 0, fmt.Errorf("%w: more than %d", ErrTooManyLines, l.max)
	}

	return n, err //nolint:wrapcheck // go-gitdiff must see io.EOF unwrapped.
}

func parseError(err error) error {
	var line int
	if _, scanErr := fmt.Sscanf(err.Error(), "gitdiff: line %d:", &line); scanErr != nil {
		line = 0
	}

	return &ParseError{Line: line}
}

func convert(gf *gitdiff.File) File {
	f := File{
		OldPath: review.NewUntrusted(""),
		NewPath: review.NewUntrusted(""),
		Status:  status(gf),
		OldMode: gf.OldMode,
		NewMode: gf.NewMode,
		Binary:  gf.IsBinary,
		Hunks:   make([]Hunk, 0, len(gf.TextFragments)),
	}

	if !gf.IsNew {
		f.OldPath = review.NewUntrusted(gf.OldName)
	}

	if !gf.IsDelete {
		f.NewPath = review.NewUntrusted(gf.NewName)
	}

	// Without a mode change git writes one mode on the index line, which
	// go-gitdiff stores as OldMode only. It holds for both sides.
	if !gf.IsNew && !gf.IsDelete && f.NewMode == 0 {
		f.NewMode = f.OldMode
	}

	for _, frag := range gf.TextFragments {
		f.Hunks = append(f.Hunks, convertHunk(frag))
	}

	return f
}

func status(gf *gitdiff.File) Status {
	switch {
	case gf.IsNew:
		return StatusAdded
	case gf.IsDelete:
		return StatusDeleted
	case gf.IsRename:
		return StatusRenamed
	case gf.IsCopy:
		return StatusCopied
	default:
		return StatusModified
	}
}

func convertHunk(frag *gitdiff.TextFragment) Hunk {
	h := Hunk{
		OldStart: int(frag.OldPosition),
		OldLines: int(frag.OldLines),
		NewStart: int(frag.NewPosition),
		NewLines: int(frag.NewLines),
		Section:  review.NewUntrusted(frag.Comment),
		Lines:    make([]Line, 0, len(frag.Lines)),
	}

	// A side with zero lines has start 0 (`@@ -0,0 +1 @@`); numbering on that
	// side never advances, so its start does not matter.
	oldN, newN := h.OldStart, h.NewStart
	for _, gl := range frag.Lines {
		text, hasNewline := strings.CutSuffix(gl.Line, "\n")
		l := Line{Kind: KindContext, Old: 0, New: 0, Text: review.NewUntrusted(text), NoNewline: !hasNewline}

		switch gl.Op {
		case gitdiff.OpContext:
			l.Old, l.New = oldN, newN
			oldN++
			newN++
		case gitdiff.OpDelete:
			l.Kind, l.Old = KindDeleted, oldN
			oldN++
		case gitdiff.OpAdd:
			l.Kind, l.New = KindAdded, newN
			newN++
		}

		h.Lines = append(h.Lines, l)
	}

	return h
}
