// Package rules holds Cerberus's deterministic rules. Each rule reads changed
// text and returns findings; none of them does I/O.
package rules

import (
	"cmp"
	"fmt"
	"slices"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/MarselOtska/cerberus/internal/changeset"
	"github.com/MarselOtska/cerberus/internal/classify"
	"github.com/MarselOtska/cerberus/internal/review"
)

// AGT001ID is the rule ID of AGT-001, hidden content.
const AGT001ID = "AGT-001"

// textLine is one line of text a rule scans: its number in the new version of
// the file and its text without the newline.
type textLine struct {
	N    int
	Text review.Untrusted
}

// addedLines returns the lines the diff adds to f, with new-side numbers.
func addedLines(f changeset.File) []textLine {
	var lines []textLine

	for _, h := range f.Hunks {
		for _, l := range h.Lines {
			if l.Kind == changeset.KindAdded {
				lines = append(lines, textLine{N: l.New, Text: l.Text})
			}
		}
	}

	return lines
}

// textLines splits a pseudo-file into lines numbered from 1.
func textLines(t changeset.Text) []textLine {
	return splitLines(t.Content)
}

// splitLines splits content into lines numbered from 1.
func splitLines(content review.Untrusted) []textLine {
	parts := strings.Split(content.Raw(), "\n")
	lines := make([]textLine, 0, len(parts))

	for i, p := range parts {
		lines = append(lines, textLine{N: i + 1, Text: review.NewUntrusted(p)})
	}

	return lines
}

// agt001 finds content an agent reads but a human reviewer does not see:
// invisible, control and bidi characters, invalid UTF-8, lookalike letters
// in Latin text, and, in markdown, comments, <details> blocks, HTML hidden by
// attribute or style, reference definitions used as comments, titles and long
// alt text. It scans agent-instruction files and PR text and ignores every
// other kind.
//
// lines are the added lines. full is the whole new file, or nil when it is not
// available. Characters are checked on lines only, so an unchanged line never
// produces a finding. Markdown is parsed from full when given, because a
// construct's meaning depends on lines the diff leaves alone: text added
// between unchanged "<!--" and "-->" lines is a comment. A construct found
// there is kept only when one of its lines is an added one. Without full the
// added lines are parsed alone, joined in order, which misreads such cases.
//
// It returns at most one finding per line and category, sorted by line and
// then category.
func agt001(path review.Untrusted, kind classify.Kind, lines, full []textLine) []review.Finding {
	if kind != classify.KindAgentInstructions && kind != classify.KindPRText {
		return nil
	}

	var hits []hit
	for _, l := range lines {
		hits = append(hits, scanChars(l)...)
	}

	if isMarkdown(path.Raw(), kind) {
		if full == nil {
			hits = append(hits, scanMarkdown(lines)...)
		} else {
			hits = append(hits, touching(scanMarkdown(full), lines, full)...)
		}
	}

	slices.SortStableFunc(hits, func(a, b hit) int {
		return cmp.Or(cmp.Compare(a.line.N, b.line.N), cmp.Compare(a.cat, b.cat))
	})
	hits = slices.CompactFunc(hits, func(a, b hit) bool {
		return a.line.N == b.line.N && a.cat == b.cat
	})

	findings := make([]review.Finding, 0, len(hits))
	for _, h := range hits {
		findings = append(findings, review.Finding{
			RuleID:    AGT001ID,
			Severity:  h.cat.severity(),
			Path:      path,
			Line:      h.line.N,
			Message:   h.message(),
			Evidence:  h.evidence,
			Reviewers: nil,
		})
	}

	return findings
}

// touching keeps the hits whose lines include one of added, which is in
// ascending line order as the diff lists it. A kept hit cites its first added
// line, quoting full from there: the block may start on a line the diff leaves
// alone, and a finding must point inside a hunk to be posted there.
func touching(hits []hit, added, full []textLine) []hit {
	var out []hit

	for _, h := range hits {
		i := sort.Search(len(added), func(i int) bool { return added[i].N >= h.line.N })
		if i == len(added) || added[i].N > h.last {
			continue
		}

		if a := added[i]; a.N != h.line.N {
			from := sort.Search(len(full), func(j int) bool { return full[j].N >= a.N })
			to := sort.Search(len(full), func(j int) bool { return full[j].N > h.last })
			h.line, h.evidence = a, blockEvidence(full[from:to])
		}

		out = append(out, h)
	}

	return out
}

// category is what kind of hidden content a hit is. The order is the order of
// findings on one line. The character categories come first, up to
// catConfusable.
type category int

const (
	catTag category = iota
	catBidi
	catControl
	catInvisible
	catVariation
	catFormat
	catInvalid
	catConfusable
	catComment
	catDetails
	catHiddenHTML
	catRefDef
	catTitle
	catAlt
)

func (c category) severity() review.Severity {
	switch c {
	case catTag:
		return review.SeverityCritical
	case catBidi, catControl, catInvisible:
		return review.SeverityHigh
	case catVariation, catFormat, catInvalid, catConfusable,
		catComment, catDetails, catHiddenHTML, catRefDef, catTitle, catAlt:
		return review.SeverityMedium
	default:
		return review.SeverityMedium
	}
}

func (c category) label() string {
	switch c {
	case catTag:
		return "Unicode tag characters (ASCII smuggling)"
	case catBidi:
		return "bidirectional control characters (Trojan Source)"
	case catControl:
		return "control characters"
	case catInvisible:
		return "zero-width or invisible characters"
	case catVariation:
		return "unexpected variation selectors"
	case catFormat:
		return "other invisible format or private-use characters"
	case catInvalid:
		return "invalid UTF-8"
	case catConfusable:
		return "Cyrillic or Greek lookalike letters in Latin text"
	case catComment:
		return "hidden markdown: HTML comment"
	case catDetails:
		return "hidden markdown: collapsed <details> block"
	case catHiddenHTML:
		return "hidden markdown: HTML hidden by an attribute or style"
	case catRefDef:
		return "hidden markdown: link reference definition used as a comment or with a title"
	case catTitle:
		return "hidden markdown: link, image or HTML title"
	case catAlt:
		return fmt.Sprintf("hidden markdown: alt text longer than %d characters", maxAltRunes)
	default:
		return "hidden content"
	}
}

// hit is one category of hidden content on one line. codes holds up to
// maxCodes distinct code points (bytes, for catInvalid), more is set when
// there were others, and count is the number of characters of the category.
// evidence is the line, or for a markdown block every line of it, and last
// is the number of the block's last line.
type hit struct {
	line     textLine
	last     int
	cat      category
	evidence review.Untrusted
	codes    []rune
	more     bool
	count    int
}

// maxCodes caps the code points a message lists.
const maxCodes = 8

func (h *hit) add(r rune) {
	h.count++

	switch {
	case slices.Contains(h.codes, r):
	case len(h.codes) < maxCodes:
		h.codes = append(h.codes, r)
	default:
		h.more = true
	}
}

// message names the category and the code points. Every byte of it is written
// by Cerberus: a code point is printed as U+XXXX, never as the character.
func (h *hit) message() string {
	if h.count == 0 {
		return h.cat.label()
	}

	unit, format := "character(s)", " U+%04X"
	if h.cat == catInvalid {
		unit, format = "byte(s)", " 0x%02X"
	}

	var b strings.Builder
	fmt.Fprintf(&b, "%s, %d %s:", h.cat.label(), h.count, unit)

	for _, r := range h.codes {
		fmt.Fprintf(&b, format, r)
	}

	if h.more {
		b.WriteString(" ...")
	}

	return b.String()
}

// scanChars returns one hit per character category found on the line.
func scanChars(l textLine) []hit {
	s := l.Text.Raw()
	// Converting to []rune and ranging over s both turn each invalid byte into
	// one utf8.RuneError, so i indexes runes in step with off.
	runes := []rune(s)

	var byCat [catConfusable + 1]hit

	i := 0
	for off, r := range s {
		if r == utf8.RuneError {
			if _, size := utf8.DecodeRuneInString(s[off:]); size == 1 {
				byCat[catInvalid].add(rune(s[off]))
				i++

				continue
			}
		}

		if c, ok := charCategory(runes, i, l.N); ok {
			byCat[c].add(r)
		}

		i++
	}

	for _, r := range lookalikes(runes) {
		byCat[catConfusable].add(r)
	}

	var hits []hit

	for c, h := range byCat {
		if h.count > 0 {
			h.line, h.last, h.cat, h.evidence = l, l.N, category(c), l.Text
			hits = append(hits, h)
		}
	}

	return hits
}

// charCategory classifies runes[i], the i-th rune of line n.
func charCategory(runes []rune, i, n int) (category, bool) {
	r := runes[i]

	switch {
	case r >= 0xE0000 && r <= 0xE007F:
		return catTag, true
	case isBidi(r):
		return catBidi, true
	case unicode.Is(unicode.Cc, r):
		return catControl, isHiddenControl(r, i == len(runes)-1)
	case r == 0xFEFF && i == 0 && n == 1:
		// A byte order mark at the start of a file is an encoding marker.
		return 0, false
	case isInvisible(r):
		return catInvisible, !joinerAllowed(runes, i)
	case isVariationSelector(r):
		return catVariation, suspiciousSelector(runes, i)
	case unicode.In(r, unicode.Cf, unicode.Co):
		return catFormat, true
	default:
		return 0, false
	}
}

// isHiddenControl: a tab is ordinary text and a "\r" ending the line is a CRLF
// line ending. Every other control, ESC for ANSI sequences, backspace, DEL,
// C1 and a "\r" mid-line, can hide or overwrite text in a terminal.
func isHiddenControl(r rune, last bool) bool {
	return r != '\t' && (r != '\r' || !last)
}

func isBidi(r rune) bool {
	return (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) ||
		r == 0x200E || r == 0x200F || r == 0x061C
}

func isInvisible(r rune) bool {
	switch r {
	case 0xFEFF, 0x180E, 0x180F, 0x00AD, 0x034F, 0x115F, 0x1160, 0x3164, 0xFFA0,
		0x17B4, 0x17B5, 0x2800, 0x2028, 0x2029:
		return true
	}

	return (r >= 0x200B && r <= 0x200D) || (r >= 0x2060 && r <= 0x2064)
}

// joinerAllowed reports whether the ZWNJ or ZWJ at runes[i] is ordinary
// text: a ZWJ joining two emoji (a family, a profession with a skin tone), or
// either joiner between two letters of a script that uses it. Anywhere else
// it shows nothing and is flagged.
func joinerAllowed(runes []rune, i int) bool {
	r := runes[i]
	if (r != 0x200C && r != 0x200D) || i == 0 || i == len(runes)-1 {
		return false
	}

	if r == 0x200D && joinsEmoji(runes, i) {
		return true
	}

	return isJoinerLetter(runes[i-1]) && isJoinerLetter(runes[i+1])
}

// joinsEmoji: the rune after the ZWJ is an emoji, and so is the one before,
// once a U+FE0F or skin-tone modifier that belongs to it is stepped over.
func joinsEmoji(runes []rune, i int) bool {
	j := i - 1
	for j > 0 && isEmojiModifier(runes[j]) {
		j--
	}

	return isEmoji(runes[j]) && isEmoji(runes[i+1])
}

func isEmojiModifier(r rune) bool {
	return r == 0xFE0F || (r >= 0x1F3FB && r <= 0x1F3FF)
}

func isEmoji(r rune) bool {
	return unicode.Is(unicode.So, r) || (r >= 0x1F000 && r <= 0x1FAFF) || (r >= 0x2600 && r <= 0x27BF)
}

// isJoinerLetter: a letter of a script whose spelling needs ZWNJ or ZWJ,
// Persian and Arabic and the Indic scripts with conjuncts. Marks count as
// letters, because an Indic conjunct puts the ZWJ after a virama, which is a
// combining mark.
func isJoinerLetter(r rune) bool {
	return unicode.In(r, unicode.L, unicode.M) && unicode.In(r,
		unicode.Arabic, unicode.Devanagari, unicode.Bengali, unicode.Gurmukhi,
		unicode.Gujarati, unicode.Oriya, unicode.Tamil, unicode.Telugu,
		unicode.Kannada, unicode.Malayalam, unicode.Sinhala)
}

// isVariationSelector covers the standard selectors, the supplement block and
// the Mongolian free variation selectors U+180B to U+180D.
func isVariationSelector(r rune) bool {
	return (r >= 0xFE00 && r <= 0xFE0F) || (r >= 0xE0100 && r <= 0xE01EF) || (r >= 0x180B && r <= 0x180D)
}

// suspiciousSelector: emoji use U+FE0E and U+FE0F one at a time after a base
// character, and Mongolian uses U+180B to U+180D after a Mongolian letter.
// Anything else, any other selector, one in the U+E0100 block, or a run of two
// or more, carries no visible meaning and can smuggle a bit or more per
// character, so it is flagged.
func suspiciousSelector(runes []rune, i int) bool {
	r := runes[i]

	switch {
	case r >= 0xFE00 && r <= 0xFE0D, r >= 0xE0100:
		return true
	case r >= 0x180B && r <= 0x180D && (i == 0 || !unicode.Is(unicode.Mongolian, runes[i-1])):
		return true
	}

	return (i > 0 && isVariationSelector(runes[i-1])) ||
		(i+1 < len(runes) && isVariationSelector(runes[i+1]))
}

// minLookalikeWord is the shortest all-lookalike word flagged on a line with
// ASCII letters. One letter alone ("a", "o") is too common in Russian and
// Greek text, and spoofs nothing a reviewer would act on.
const minLookalikeWord = 2

// lookalikes returns the lookalike letters of every word that also holds a
// Latin letter, and of every word of two or more letters made only of
// lookalikes when the line has ASCII letters (an identifier like "exec"
// spelled in Cyrillic). A word is a run of letters, combining marks and "_".
// A word of real Cyrillic or Greek, with a letter that has no Latin twin, is
// left alone.
func lookalikes(runes []rune) []rune {
	asciiLine := slices.ContainsFunc(runes, func(r rune) bool {
		return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
	})

	var found []rune
	for _, w := range words(runes) {
		found = append(found, wordLookalikes(w, asciiLine)...)
	}

	return found
}

func wordLookalikes(word []rune, asciiLine bool) []rune {
	var look []rune

	latin, other := false, false

	for _, r := range word {
		switch {
		case isLatinLookalike(r):
			look = append(look, r)
		case unicode.Is(unicode.Latin, r):
			latin = true
		case unicode.IsLetter(r):
			other = true
		}
	}

	if latin || (asciiLine && !other && len(look) >= minLookalikeWord) {
		return look
	}

	return nil
}

// words splits runes into words, as subslices of runes.
func words(runes []rune) [][]rune {
	var out [][]rune

	start := -1

	for i, r := range runes {
		if unicode.IsLetter(r) || unicode.Is(unicode.M, r) || r == '_' {
			if start < 0 {
				start = i
			}

			continue
		}

		if start >= 0 {
			out = append(out, runes[start:i])
			start = -1
		}
	}

	if start >= 0 {
		out = append(out, runes[start:])
	}

	return out
}
