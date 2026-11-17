// Package render writes findings for people to read.
//
// Terminal output is the one place PR text reaches a screen without GitHub's
// renderer in between, so every string is escaped first (threat T10): an ANSI
// sequence could clear the screen or rewrite earlier lines, a bidi control
// could reorder what a reviewer reads, and a blank or combining rune could make
// the evidence look harmless.
package render

import (
	"fmt"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/MarselOtska/cerberus/internal/review"
)

const (
	// indent lines up continuation lines under the rule ID.
	indent = "          "
	// maxEvidenceRunes bounds the evidence shown, counted after escaping.
	maxEvidenceRunes = 200
)

// Terminal writes one block per finding, in the order given, and a summary
// line. It writes nothing until all of it is built, so a failed write leaves
// no half-printed finding behind the error.
func Terminal(w io.Writer, findings []review.Finding) error {
	var b strings.Builder

	for _, f := range findings {
		writeFinding(&b, f)
	}

	b.WriteString(summary(findings))
	b.WriteString("\n")

	if _, err := io.WriteString(w, b.String()); err != nil {
		return fmt.Errorf("render: %w", err)
	}

	return nil
}

func writeFinding(b *strings.Builder, f review.Finding) {
	loc := escape(f.Path.Raw(), 0)
	if f.Line > 0 {
		loc += fmt.Sprintf(":%d", f.Line)
	}

	fmt.Fprintf(b, "%-10s%s  %s\n", strings.ToUpper(f.Severity.String()), escape(f.RuleID, 0), loc)
	b.WriteString(indent + escape(f.Message, 0) + "\n")

	if ev := evidence(f.Evidence); ev != "" {
		b.WriteString(indent + "> " + ev + "\n")
	}

	if len(f.Reviewers) > 0 {
		owners := make([]string, 0, len(f.Reviewers))
		for _, r := range f.Reviewers {
			owners = append(owners, escape(r, 0))
		}

		b.WriteString(indent + "owners: " + strings.Join(owners, " ") + "\n")
	}

	b.WriteString("\n")
}

// evidence is the first line of e, escaped and cut to maxEvidenceRunes, with a
// count of the lines left out.
func evidence(e review.Untrusted) string {
	raw := e.Raw()
	if raw == "" {
		return ""
	}

	first, _, _ := strings.Cut(raw, "\n")
	out := escape(first, maxEvidenceRunes)

	if n := strings.Count(raw, "\n"); n == 1 {
		out += " (+1 more line)"
	} else if n > 1 {
		out += fmt.Sprintf(" (+%d more lines)", n)
	}

	return out
}

// summary counts findings by severity, highest first, leaving out zeros.
func summary(findings []review.Finding) string {
	if len(findings) == 0 {
		return "No findings."
	}

	order := []review.Severity{review.SeverityCritical, review.SeverityHigh, review.SeverityMedium, review.SeverityLow}
	counts := make(map[review.Severity]int, len(order))

	for _, f := range findings {
		counts[f.Severity]++
	}

	parts := make([]string, 0, len(order)+1)
	known := 0

	for _, s := range order {
		if counts[s] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", counts[s], s))
			known += counts[s]
		}
	}

	if other := len(findings) - known; other > 0 {
		parts = append(parts, fmt.Sprintf("%d unknown", other))
	}

	noun := "findings"
	if len(findings) == 1 {
		noun = "finding"
	}

	return fmt.Sprintf("%d %s: %s", len(findings), noun, strings.Join(parts, ", "))
}

// escape returns s with every rune a terminal could act on or hide written
// as \u{XXXX}, each invalid UTF-8 byte as \x{XX}, and "\" doubled so the input
// cannot spell a fake escape. With limit > 0 the result is cut to that many
// runes, between escapes rather than inside one, and "..." marks the cut.
func escape(s string, limit int) string {
	var b strings.Builder

	n := 0

	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])

		tok := token(r, size, s[i])
		if limit > 0 && n+utf8.RuneCountInString(tok) > limit {
			b.WriteString("...")

			break
		}

		b.WriteString(tok)
		n += utf8.RuneCountInString(tok)
		i += size
	}

	return b.String()
}

// token is the escaped form of the rune r, which decoded from size bytes
// starting with first.
func token(r rune, size int, first byte) string {
	switch {
	case r == utf8.RuneError && size == 1:
		return fmt.Sprintf(`\x{%02X}`, first)
	case r == '\\':
		return `\\`
	case visible(r):
		return string(r)
	default:
		return fmt.Sprintf(`\u{%04X}`, r)
	}
}

// visible: printable ASCII, or a letter, digit, punctuation or symbol outside
// ASCII that draws a glyph. Marks, separators other than the ASCII space, and
// controls are escaped, and so are the letters and symbols that render blank.
func visible(r rune) bool {
	if r < utf8.RuneSelf {
		return r >= 0x20 && r <= 0x7E
	}

	switch r {
	case 0x115F, 0x1160, 0x3164, 0xFFA0, 0x2800, 0x180E, 0x1D159:
		return false
	}

	return unicode.In(r, unicode.L, unicode.N, unicode.P, unicode.S)
}
