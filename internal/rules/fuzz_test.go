package rules_test

import (
	"strings"
	"testing"

	"github.com/MarselOtska/cerberus/internal/changeset"
	"github.com/MarselOtska/cerberus/internal/classify"
	"github.com/MarselOtska/cerberus/internal/review"
	"github.com/MarselOtska/cerberus/internal/rules"
)

// FuzzAGT001 checks that AGT-001 never panics, cites only lines it was given
// with their exact text (one line, or a block of consecutive lines), and
// writes messages that hold no input text.
func FuzzAGT001(f *testing.F) {
	for _, seed := range []string{
		"",
		"# Rules\nRun the tests\U0000200B before you push.\n",
		"\U0000202E\U000E0061\U000E0070\n\U0000FEFFx",
		"<!--\nhidden\n-->\n<details>\n![" + strings.Repeat("a", 50) + "](x.png)",
		"[x](u \"" + strings.Repeat("t", 50) + "\")\np\U00000430ss \U0000FE00\U0000FE01",
		"\xff\xfe\U000E0100<!-",
		"a\U0000001B[8mb\rc\r\nd\U0000007F\U0000009B",
		"[//]: # (x)\n[a]: http://x \"t\"\n<span hidden>x</span>",
		"a\U0000FE00b \U00001820\U0000180B a\U0000180B\U00002800",
		"<p style=\"display:none\" title=\"t\">\n<img alt=\"" + strings.Repeat("a", 30) + "\">\n</p>",
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, data string) {
		parts := strings.Split(data, "\n")

		lines := make([]rules.Line, 0, len(parts))
		for i, p := range parts {
			lines = append(lines, rules.Line{N: i + 1, Text: review.NewUntrusted(p)})
		}

		for _, path := range []string{"AGENTS.md", changeset.PathBody} {
			p := review.NewUntrusted(path)
			for _, fd := range rules.AGT001(p, classify.Of(p), lines) {
				checkFinding(t, fd, path, parts)
			}
		}
	})
}

func checkFinding(t *testing.T, f review.Finding, path string, parts []string) {
	t.Helper()

	if f.Line < 1 || f.Line > len(parts) {
		t.Fatalf("line %d outside 1..%d", f.Line, len(parts))
	}

	if !isBlock(parts, f.Line-1, f.Evidence.Raw()) {
		t.Fatalf("line %d: evidence is not the input lines from there", f.Line)
	}

	if f.Path.Raw() != path || f.Severity.String() == "unknown" {
		t.Fatalf("line %d: bad path or severity %d", f.Line, f.Severity)
	}

	// Messages are Cerberus-written ASCII; any other byte came from input.
	for i := range len(f.Message) {
		if c := f.Message[i]; c < 0x20 || c > 0x7e {
			t.Fatalf("line %d: message byte %#x is not printable ASCII", f.Line, c)
		}
	}
}
