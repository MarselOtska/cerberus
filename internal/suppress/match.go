package suppress

import (
	"strings"

	"github.com/MarselOtska/cerberus/internal/changeset"
	"github.com/MarselOtska/cerberus/internal/review"
)

// This file is the one in internal/suppress that may call Untrusted.Raw (the
// forbidigo allowlist in .golangci.yml names it). It compares paths and line
// text and returns findings and reasons; no text is printed or logged here.

// Tree reads files at one commit. It is rules.Tree, restated so this package
// does not import the rules.
type Tree interface {
	File(path review.Untrusted) (review.Untrusted, bool)
}

// Input is what an inline suppression is checked against.
type Input struct {
	Diff changeset.Diff
	// Base and Head read the two commits; nil reads nothing, so no inline
	// suppression applies.
	Base, Head Tree
	// Withheld lists the paths whose content the trace does not hold
	// (scanners.Report.Withheld). Replay reads a placeholder there, so the
	// findings on such a path may differ from the scan's, and the High
	// gitleaks/not-scanned finding each one has is what keeps the verdict the
	// same. No suppression applies on these paths, config or inline.
	Withheld []review.Untrusted
}

// Suppressed is a finding a suppression removed, where the suppression came
// from, and its reason. A config reason is maintainer text from the base
// branch and an inline one is file text; both are Untrusted, so one sanitizer
// path renders them.
type Suppressed struct {
	Finding review.Finding
	Source  Source
	Reason  review.Untrusted
}

// Apply splits findings into the ones kept and the ones a suppression
// removed, each in the order given. A config entry is tried first, then an
// inline comment. A model finding, and any finding on a withheld path, is
// always kept.
func Apply(findings []review.Finding, entries []Entry, in Input) (kept []review.Finding, suppressed []Suppressed) {
	files := newReader(in)

	for _, f := range findings {
		if isModel(f.RuleID) || files.withheld[f.Path.Raw()] {
			kept = append(kept, f)

			continue
		}

		if e, ok := byConfig(f, entries); ok {
			suppressed = append(suppressed, Suppressed{Finding: f, Source: SourceConfig, Reason: review.NewUntrusted(e.Reason)})

			continue
		}

		if reason, ok := files.inline(f); ok {
			suppressed = append(suppressed, Suppressed{Finding: f, Source: SourceInline, Reason: review.NewUntrusted(reason)})

			continue
		}

		kept = append(kept, f)
	}

	return kept, suppressed
}

// byConfig is the first entry for the finding's rule whose path equals the
// finding's, or is a directory prefix of it. A finding on PR text has no file
// path, and ValidPath refuses any pr:// path, so it never matches.
func byConfig(f review.Finding, entries []Entry) (Entry, bool) {
	path := f.Path.Raw()
	if path == "" || changeset.IsPseudo(path) {
		return Entry{}, false
	}

	for _, e := range entries {
		if e.Rule != f.RuleID {
			continue
		}

		if path == e.Path || (strings.HasSuffix(e.Path, "/") && strings.HasPrefix(path, e.Path)) {
			return e, true
		}
	}

	return Entry{}, false
}

// reader reads each file at most once per side and Apply call.
type reader struct {
	in       Input
	withheld map[string]bool
	head     map[string]content
	base     map[string]content
}

type content struct {
	text string
	ok   bool
}

func newReader(in Input) *reader {
	w := make(map[string]bool, len(in.Withheld))
	for _, p := range in.Withheld {
		w[p.Raw()] = true
	}

	return &reader{in: in, withheld: w, head: map[string]content{}, base: map[string]content{}}
}

func read(t Tree, cache map[string]content, path string) content {
	if c, ok := cache[path]; ok {
		return c
	}

	c := content{text: "", ok: false}
	if t != nil {
		text, ok := t.File(review.NewUntrusted(path))
		c = content{text: text.Raw(), ok: ok}
	}

	cache[path] = c

	return c
}

// inline is the reason of a cerberus-ignore comment for f's rule, written on
// f's line or on the line above it in the head file. It counts only when the
// diff added neither the comment line nor f's line, and the base file at the
// same path already held the suppressed text: a line equal to f's line for the
// same-line form, or the comment line immediately followed by f's line for the
// line-above form. The pair may sit at other line numbers in base (a move
// keeps it), but a pull request that rewrites the line under an old comment
// leaves base without the pair, so the finding is kept.
func (r *reader) inline(f review.Finding) (string, bool) {
	path := f.Path.Raw()
	if path == "" || changeset.IsPseudo(path) || f.Line < 1 || !inlineSeverity(f.Severity) {
		return "", false
	}

	file, inDiff := diffFile(r.in.Diff, path)
	if inDiff && (file.Binary || addedAt(file, f.Line)) {
		return "", false
	}

	head := read(r.in.Head, r.head, path)
	if !head.ok {
		return "", false
	}

	target, ok := lineAt(head.text, f.Line)
	if !ok {
		return "", false
	}

	if got, reason, ok := ParseInline(target); ok && got == f.RuleID &&
		r.inBase(path, func(text string) bool { return hasLine(text, target) }) {
		return reason, true
	}

	above, reason, ok := comment(head.text, f.Line-1, f.RuleID)
	if !ok || (inDiff && addedAt(file, f.Line-1)) ||
		!r.inBase(path, func(text string) bool { return hasPair(text, above, target) }) {
		return "", false
	}

	return reason, true
}

// inBase reports whether the base file at path exists and has.
func (r *reader) inBase(path string, has func(text string) bool) bool {
	base := read(r.in.Base, r.base, path)

	return base.ok && has(base.text)
}

// comment is line n of text and its reason, when that line holds a
// cerberus-ignore comment for rule.
func comment(text string, n int, rule string) (line, reason string, ok bool) {
	line, ok = lineAt(text, n)
	if !ok {
		return "", "", false
	}

	got, reason, ok := ParseInline(line)
	if !ok || got != rule {
		return "", "", false
	}

	return line, reason, true
}

// addedAt reports whether the diff added head line n of file.
func addedAt(file changeset.File, n int) bool {
	l, shown := file.LineAt(changeset.SideNew, n)

	return shown && l.Kind == changeset.KindAdded
}

// inlineSeverity is true for Low to High. Critical is suppressed by config
// only, and a severity outside the defined levels ranks as Critical.
func inlineSeverity(s review.Severity) bool {
	return s >= review.SeverityLow && s < review.SeverityCritical
}

// diffFile is the diff's file with that path after the change. A deleted
// file has no head line to suppress on.
func diffFile(d changeset.Diff, path string) (changeset.File, bool) {
	for _, f := range d.Files {
		if f.Status != changeset.StatusDeleted && f.NewPath.Raw() == path {
			return f, true
		}
	}

	return changeset.File{}, false
}

// lineAt is line n of text, counting from 1, without its "\n" and with one
// trailing "\r" stripped.
func lineAt(text string, n int) (string, bool) {
	if n < 1 {
		return "", false
	}

	for i := 1; ; i++ {
		line, rest, more := strings.Cut(text, "\n")
		if i == n {
			if !more && line == "" {
				return "", false
			}

			return strings.TrimSuffix(line, "\r"), true
		}

		if !more {
			return "", false
		}

		text = rest
	}
}

// hasLine reports whether text has a line equal to want, each compared with
// one trailing "\r" stripped.
func hasLine(text, want string) bool {
	for {
		line, rest, more := strings.Cut(text, "\n")
		if strings.TrimSuffix(line, "\r") == want {
			return true
		}

		if !more {
			return false
		}

		text = rest
	}
}

// hasPair reports whether text has a line equal to first immediately followed
// by a line equal to second, each compared with one trailing "\r" stripped.
// The empty string after a final "\n" is not a line. first is a comment line,
// so it is never empty and the initial prev never matches it.
func hasPair(text, first, second string) bool {
	prev := ""

	for {
		line, rest, more := strings.Cut(text, "\n")
		if !more && line == "" {
			return false
		}

		line = strings.TrimSuffix(line, "\r")
		if prev == first && line == second {
			return true
		}

		if !more {
			return false
		}

		prev, text = line, rest
	}
}
