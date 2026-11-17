package render_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/MarselOtska/cerberus/internal/render"
	"github.com/MarselOtska/cerberus/internal/review"
)

func finding(sev review.Severity, path string, line int, evidence string, reviewers ...string) review.Finding {
	return review.Finding{
		RuleID:    "AGT-003",
		Severity:  sev,
		Path:      review.NewUntrusted(path),
		Line:      line,
		Message:   "Agent configuration references remote content",
		Evidence:  review.NewUntrusted(evidence),
		Reviewers: reviewers,
	}
}

func terminal(t *testing.T, fs ...review.Finding) string {
	t.Helper()

	var b strings.Builder
	if err := render.Terminal(&b, fs); err != nil {
		t.Fatal(err)
	}

	return b.String()
}

func TestTerminal(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		in   []review.Finding
		want string
	}{
		{name: "no findings", in: nil, want: "No findings.\n"},
		{
			name: "one finding with owners",
			in:   []review.Finding{finding(review.SeverityHigh, "AGENTS.md", 12, "see https://example.com/x", "@org/security", "@alice")},
			want: "" +
				"HIGH      AGT-003  AGENTS.md:12\n" +
				"          Agent configuration references remote content\n" +
				"          > see https://example.com/x\n" +
				"          owners: @org/security @alice\n" +
				"\n" +
				"1 finding: 1 high\n",
		},
		{
			name: "file-level finding, no evidence, no owners",
			in:   []review.Finding{finding(review.SeverityMedium, "docs/a.png", 0, "")},
			want: "" +
				"MEDIUM    AGT-003  docs/a.png\n" +
				"          Agent configuration references remote content\n" +
				"\n" +
				"1 finding: 1 medium\n",
		},
		{
			name: "multi-line evidence shows the first line",
			in: []review.Finding{
				finding(review.SeverityCritical, "a.md", 1, "<!--\nhidden\n-->"),
				finding(review.SeverityLow, "b.md", 2, "one\ntwo"),
			},
			want: "" +
				"CRITICAL  AGT-003  a.md:1\n" +
				"          Agent configuration references remote content\n" +
				"          > <!-- (+2 more lines)\n" +
				"\n" +
				"LOW       AGT-003  b.md:2\n" +
				"          Agent configuration references remote content\n" +
				"          > one (+1 more line)\n" +
				"\n" +
				"2 findings: 1 critical, 1 low\n",
		},
		{
			name: "summary orders severities and counts unknown",
			in: []review.Finding{
				finding(review.SeverityHigh, "a", 1, ""),
				finding(0, "b", 1, ""),
				finding(review.SeverityCritical, "c", 1, ""),
				finding(review.SeverityHigh, "d", 1, ""),
			},
			want: "" +
				"HIGH      AGT-003  a:1\n          Agent configuration references remote content\n\n" +
				"UNKNOWN   AGT-003  b:1\n          Agent configuration references remote content\n\n" +
				"CRITICAL  AGT-003  c:1\n          Agent configuration references remote content\n\n" +
				"HIGH      AGT-003  d:1\n          Agent configuration references remote content\n\n" +
				"4 findings: 1 critical, 2 high, 1 unknown\n",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if diff := cmp.Diff(tt.want, terminal(t, tt.in...)); diff != "" {
				t.Errorf("output (-want +got):\n%s", diff)
			}
		})
	}
}

// Each hostile class goes through Path, Evidence, Message and Reviewers alike,
// and must come out as plain printable text.
func TestTerminalEscapes(t *testing.T) {
	t.Parallel()

	long := strings.Repeat("a", 250)

	tests := []struct {
		name string
		in   string
		want string
	}{
		{name: "bidi override", in: "ab\U0000202Ecd", want: `ab\u{202E}cd`},
		{name: "tag characters", in: "x\U000E0041\U000E007F", want: `x\u{E0041}\u{E007F}`},
		{name: "ANSI clear screen", in: "a\x1b[2Jb", want: `a\u{001B}[2Jb`},
		{name: "carriage return", in: "safe\rEVIL", want: `safe\u{000D}EVIL`},
		{name: "tab and newline", in: "a\tb", want: `a\u{0009}b`},
		{name: "fake escape", in: `\u{202E}`, want: `\\u{202E}`},
		{name: "invalid UTF-8", in: "a\xff\xc3b", want: `a\x{FF}\x{C3}b`},
		{name: "combining mark", in: "e\U00000301", want: `e\u{0301}`},
		{name: "blank letter", in: "a\U00003164b\U00002800", want: `a\u{3164}b\u{2800}`},
		{name: "blank musical symbol", in: "a\U0001D159b", want: `a\u{1D159}b`},
		{name: "zero width and no-break space", in: "a\U0000200B\U000000A0b", want: `a\u{200B}\u{00A0}b`},
		{name: "visible non-ASCII kept", in: "caf\U000000E9 \U00004E2D \U0001F600", want: "caf\U000000E9 \U00004E2D \U0001F600"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			f := review.Finding{
				RuleID:    "AGT-001",
				Severity:  review.SeverityHigh,
				Path:      review.NewUntrusted(tt.in),
				Line:      3,
				Message:   tt.in,
				Evidence:  review.NewUntrusted(tt.in),
				Reviewers: []string{tt.in},
			}
			want := "" +
				"HIGH      AGT-001  " + tt.want + ":3\n" +
				"          " + tt.want + "\n" +
				"          > " + tt.want + "\n" +
				"          owners: " + tt.want + "\n" +
				"\n" +
				"1 finding: 1 high\n"

			if diff := cmp.Diff(want, terminal(t, f)); diff != "" {
				t.Errorf("output (-want +got):\n%s", diff)
			}
		})
	}

	t.Run("long evidence", func(t *testing.T) {
		t.Parallel()

		got := terminal(t, finding(review.SeverityHigh, "a.md", 1, long+"\nnext"))
		want := "" +
			"HIGH      AGT-003  a.md:1\n" +
			"          Agent configuration references remote content\n" +
			"          > " + long[:200] + "... (+1 more line)\n" +
			"\n" +
			"1 finding: 1 high\n"

		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("output (-want +got):\n%s", diff)
		}
	})

	// The cut falls between escapes: 198 runes plus a 7-rune escape would
	// pass 200, so the escape is left out whole.
	t.Run("cut before an escape", func(t *testing.T) {
		t.Parallel()

		got := terminal(t, finding(review.SeverityHigh, "a.md", 1, long[:198]+"\U0000202Ez"))
		want := "" +
			"HIGH      AGT-003  a.md:1\n" +
			"          Agent configuration references remote content\n" +
			"          > " + long[:198] + "...\n" +
			"\n" +
			"1 finding: 1 high\n"

		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("output (-want +got):\n%s", diff)
		}
	})
}

type failWriter struct{}

var errWrite = errors.New("disk full")

func (failWriter) Write([]byte) (int, error) { return 0, errWrite }

func TestTerminalWriteError(t *testing.T) {
	t.Parallel()

	err := render.Terminal(failWriter{}, nil)
	if !errors.Is(err, errWrite) || err.Error() != "render: disk full" {
		t.Errorf("err = %v, want render: disk full", err)
	}
}
