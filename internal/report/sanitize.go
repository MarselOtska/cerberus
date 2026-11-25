package report

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"strconv"
	"strings"

	"github.com/MarselOtska/cerberus/internal/render"
	"github.com/MarselOtska/cerberus/internal/review"
)

// This file is the only one in internal/report that may call Untrusted.Raw
// (the forbidigo rule in .golangci.yml enforces it). PR text leaves it in one
// of four forms, each safe where it goes (threats T3 and T10):
//
//   - inside a Markdown code span or fenced code block, escaped by
//     render.Escape, so GitHub draws it as literal text: no link, autolink,
//     image, HTML, @-mention, #-reference or emoji, and no invisible rune;
//   - as a file path for an API field, only when escaping would not change it;
//   - as a percent-encoded SARIF URI;
//   - as a SHA-256 fingerprint.

const (
	// pseudoPrefix marks a path that names PR text, such as the title, rather
	// than a file. It mirrors changeset.PseudoPrefix, which report may not
	// import; a test keeps the two equal.
	pseudoPrefix = "pr://"
	// maxPathBytes bounds a path sent to the API. Git allows longer ones, but
	// GitHub cannot show them in a review comment either.
	maxPathBytes = 1024
	// fingerprintVersion is hashed into every fingerprint, so a change to what
	// identifies a finding starts a new series instead of matching old ones.
	fingerprintVersion = "cerberus/v1"
)

// codeSpan is s as a Markdown code span: escaped, cut to limit runes when
// limit > 0, and fenced with one more backtick than the longest run of
// backticks in it, so no run inside can close the span. Escaping leaves no line
// break, so the span cannot end the paragraph or start a new block.
func codeSpan(s string, limit int) string {
	esc := render.Escape(s, limit)
	if esc == "" {
		return "(empty)"
	}

	fence := strings.Repeat("`", longestRun(esc, '`')+1)

	// The spaces keep a leading or trailing backtick apart from the fence.
	// CommonMark strips one space from each side when both are there.
	return fence + " " + esc + " " + fence
}

// untrustedSpan is u as a code span; see codeSpan.
func untrustedSpan(u review.Untrusted, limit int) string {
	return codeSpan(u.Raw(), limit)
}

// evidenceLines is u split into at most maxLines lines, each escaped and cut
// to maxRunes runes, and the number of lines left out. Escaping turns a lone
// carriage return into \u{000D}, so no line break survives inside a line.
func evidenceLines(u review.Untrusted, maxLines, maxRunes int) (lines []string, left int) {
	raw := u.Raw()
	if raw == "" {
		return nil, 0
	}

	all := strings.Split(strings.TrimSuffix(raw, "\n"), "\n")

	shown := all
	if len(shown) > maxLines {
		shown = shown[:maxLines]
	}

	lines = make([]string, len(shown))
	for i, l := range shown {
		lines[i] = render.Escape(l, maxRunes)
	}

	return lines, len(all) - len(shown)
}

// codeBlock is u as a fenced code block (see evidenceLines), with a note of
// the lines left out. The fence is longer than any run of backticks in the
// text, so no line can close it, and it has no info string.
func codeBlock(u review.Untrusted, maxLines, maxRunes int) string {
	lines, left := evidenceLines(u, maxLines, maxRunes)
	if lines == nil {
		return ""
	}

	run := 0
	for _, l := range lines {
		run = max(run, longestRun(l, '`'))
	}

	fence := strings.Repeat("`", max(3, run+1))

	return fence + "\n" + strings.Join(lines, "\n") + "\n" + fence + "\n" + moreLines(left)
}

// moreLines is the note for left lines of evidence left out, or "".
func moreLines(left int) string {
	switch left {
	case 0:
		return ""
	case 1:
		return "(+1 more line)\n"
	default:
		return "(+" + strconv.Itoa(left) + " more lines)\n"
	}
}

// apiPath is the path of f for an API field that GitHub shows as a file name,
// such as the path of a review comment or a check run annotation. It is
// returned only when it names a file and escaping would leave it unchanged,
// so no control, invisible rune or invalid byte reaches GitHub's UI. Other
// findings appear only in the summary, where the path is a code span.
func apiPath(f review.Finding) (string, bool) {
	p := f.Path.Raw()

	switch {
	case p == "", len(p) > maxPathBytes, strings.HasPrefix(p, pseudoPrefix), strings.HasPrefix(p, "/"):
		return "", false
	case render.Escape(p, 0) != p:
		// Escape doubles a backslash, so a path with one is refused too.
		return "", false
	default:
		return p, true
	}
}

// isPseudo reports whether f is about PR text rather than a file.
func isPseudo(f review.Finding) bool {
	return strings.HasPrefix(f.Path.Raw(), pseudoPrefix)
}

// sarifURI is the path of f as a relative URI reference for SARIF: each
// segment percent-encoded, so a space, "#", "?" or invalid byte cannot change
// what the URI names, and ":" cannot give it a scheme. A path that cannot be a relative file URI (empty, a
// pseudo-path, absolute, or with an empty, "." or ".." segment) returns false.
func sarifURI(f review.Finding) (string, bool) {
	p := f.Path.Raw()
	if p == "" || len(p) > maxPathBytes || strings.HasPrefix(p, pseudoPrefix) {
		return "", false
	}

	segs := strings.Split(p, "/")
	for i, s := range segs {
		if s == "" || s == "." || s == ".." {
			return "", false
		}

		// PathEscape keeps ":", which in the first segment would make the
		// reference absolute, with a scheme such as file: that ignores
		// %SRCROOT%. Encoding it everywhere keeps every URI relative.
		segs[i] = strings.ReplaceAll(url.PathEscape(s), ":", "%3A")
	}

	return strings.Join(segs, "/"), true
}

// fingerprint identifies f across pushes: a SHA-256 over the rule, the path
// and the evidence, as lowercase hex. The line is left out, so an edit above
// the finding does not make it look new. Two findings that agree on all three
// share a fingerprint; occurrence tells them apart.
func fingerprint(f review.Finding, occurrence int) string {
	h := sha256.New()

	for _, part := range []string{fingerprintVersion, f.RuleID, f.Path.Raw(), f.Evidence.Raw(), strconv.Itoa(occurrence)} {
		// A length prefix, so ("ab", "c") and ("a", "bc") hash differently.
		h.Write([]byte(strconv.Itoa(len(part)) + ":" + part))
	}

	return hex.EncodeToString(h.Sum(nil))
}

// parseMarker reads the hidden marker at the very start of a comment body:
// the summary marker, or a finding marker with its 64-hex fingerprint. Text
// anywhere else in the body is ignored, so a marker quoted inside evidence
// never counts.
func parseMarker(body review.Untrusted) (kind markerKind, fp string) {
	raw := body.Raw()

	if strings.HasPrefix(raw, summaryMarker) {
		return markerSummary, ""
	}

	rest, ok := strings.CutPrefix(raw, findingMarkerOpen)
	if !ok || len(rest) < sha256.Size*2+len(markerClose) {
		return markerNone, ""
	}

	fp, tail := rest[:sha256.Size*2], rest[sha256.Size*2:]
	if !isLowerHex(fp) || !strings.HasPrefix(tail, markerClose) {
		return markerNone, ""
	}

	return markerFinding, fp
}

func isLowerHex(s string) bool {
	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}

	return true
}

// longestRun is the length of the longest run of c in s.
func longestRun(s string, c byte) int {
	best, cur := 0, 0

	for i := range len(s) {
		if s[i] == c {
			cur++
			best = max(best, cur)
		} else {
			cur = 0
		}
	}

	return best
}
