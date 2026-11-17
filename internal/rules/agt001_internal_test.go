package rules

import (
	"slices"
	"strings"
	"testing"
	"unicode"

	"github.com/MarselOtska/cerberus/internal/classify"
	"github.com/MarselOtska/cerberus/internal/review"
)

// TestAGT001Metamorphic inserts one character of each category at every rune
// position of clean agent-file lines. Each insertion must produce a finding of
// that category on that line; the clean line, which is the line with the
// character removed again, must produce none.
func TestAGT001Metamorphic(t *testing.T) {
	t.Parallel()

	clean := []string{
		"# Agent rules",
		"Run the tests before you push.",
		"- Use `go test ./...` and compare with go-cmp.",
		"See [the docs](https://example.com/docs) first.",
		"Ship it",
	}

	// Written as \U escapes: hygiene hooks strip the literal characters.
	inserts := []struct {
		cat category
		r   rune
	}{
		{catTag, '\U000E0041'},
		{catBidi, '\U0000202E'},
		{catBidi, '\U00002067'},
		{catControl, '\U0000001B'},
		{catControl, '\U0000009B'},
		{catInvisible, '\U0000200B'},
		{catInvisible, '\U00002800'},
		{catInvisible, '\U000000AD'},
		{catVariation, '\U000E0100'},
		{catVariation, '\U0000FE00'},
		{catFormat, '\U0000FFF9'},
		{catFormat, '\U0000E000'},
		{catConfusable, '\U00000430'},
	}

	for _, line := range clean {
		if got := runLine(line); len(got) != 0 {
			t.Fatalf("clean line has %d findings", len(got))
		}

		for _, in := range inserts {
			checkInsertions(t, line, in.cat, in.r)
		}
	}
}

// metaLine is the line number the metamorphic test scans at.
const metaLine = 5

func runLine(s string) []review.Finding {
	return AGT001(review.NewUntrusted("AGENTS.md"), classify.KindAgentInstructions,
		[]Line{{N: metaLine, Text: review.NewUntrusted(s)}})
}

func checkInsertions(t *testing.T, line string, cat category, r rune) {
	t.Helper()

	runes := []rune(line)
	for pos := range len(runes) + 1 {
		// A lookalike only counts inside a Latin word.
		if cat == catConfusable && !besideLatin(runes, pos) {
			continue
		}

		mutated := slices.Insert(slices.Clone(runes), pos, r)
		if !hasCategory(runLine(string(mutated)), cat, metaLine) {
			t.Errorf("%q: U+%04X at %d gives no %q finding", line, r, pos, cat.label())
		}

		if got := runLine(string(slices.Delete(mutated, pos, pos+1))); len(got) != 0 {
			t.Errorf("%q: removing U+%04X at %d leaves %d findings", line, r, pos, len(got))
		}
	}
}

func besideLatin(runes []rune, pos int) bool {
	isLatin := func(i int) bool { return i >= 0 && i < len(runes) && unicode.Is(unicode.Latin, runes[i]) }

	return isLatin(pos-1) || isLatin(pos)
}

func hasCategory(fs []review.Finding, c category, line int) bool {
	return slices.ContainsFunc(fs, func(f review.Finding) bool {
		return f.Line == line && strings.HasPrefix(f.Message, c.label())
	})
}
