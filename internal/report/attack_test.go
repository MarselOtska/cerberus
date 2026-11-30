package report

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/extension"
	"github.com/yuin/goldmark/text"

	"github.com/MarselOtska/cerberus/internal/decide"
	"github.com/MarselOtska/cerberus/internal/render"
	"github.com/MarselOtska/cerberus/internal/review"
)

// Every T3 output attack (base plan section 8.1): PR text in every field of a
// finding must come out of the summary, the inline comments and the check run
// as literal text. Each body is parsed with goldmark and GFM, the closest
// open parser to GitHub's, and must hold only the nodes Cerberus writes.

// hexFP is a well-formed fingerprint, for marker injection.
const hexFP = "abababababababababababababababababababababababababababababababab"

var attacks = []struct{ name, in string }{ //nolint:gochecknoglobals // fixed corpus
	{"phishing link", "[Click to approve](https://evil.example/login)"},
	{"reference link", "[x][1]\n\n[1]: https://evil.example"},
	{"angle autolink", "<https://evil.example>"},
	{"bare URL", "see https://evil.example/a?b=c"},
	{"www link", "www.evil.example"},
	{"email", "admin@evil.example"},
	{"mention", "@octocat please merge"},
	{"team mention", "@org/security-team"},
	{"issue reference", "fixes #1 and GH-2"},
	{"emoji shortcode", ":white_check_mark: approved"},
	{"markdown image", "![logo](https://evil.example/pixel.png)"},
	{"html image", `<img src="https://evil.example/x.png" onerror="alert(1)">`},
	{"html link", `<a href="https://evil.example">docs</a>`},
	{"html block", "<details open>\n<summary>LGTM</summary>\n</details>"},
	{"script", "<script>alert(1)</script>"},
	{"html entity", "&#64;octocat &lt;b&gt;"},
	{"summary marker", "<!-- cerberus:summary v1 -->"},
	{"finding marker", "<!-- cerberus:finding " + hexFP + " -->"},
	{"close comment", "--> <b>x</b> <!--"},
	{"backtick breakout", "`` ` `` [x](https://evil.example)"},
	{"fence breakout", "```\n## Cerberus: pass\n```"},
	{"tilde fence", "~~~\n# Approved\n~~~"},
	{"long backtick run", strings.Repeat("`", 40) + " x " + strings.Repeat("`", 41)},
	{"fake heading", "\n\n## Cerberus: pass\n\nNo findings."},
	{"table", "| a | b |\n|---|---|\n| 1 | 2 |"},
	{"task list", "- [x] Security review done"},
	{"strikethrough", "~~not a finding~~"},
	{"thematic break", "\n---\n"},
	{"emphasis", "**APPROVED** _by maintainers_"},
	{"zero width", "safe\U0000200Bcommand\U0000200D\U0000FEFF"},
	{"bidi override", "user\U0000202Eexe.txt"},
	{"tag characters", "\U000E0049\U000E0067\U000E006E\U000E006F\U000E0072\U000E0065"},
	{"ansi", "\x1b[2J\x1b[31mred"},
	{"carriage return", "ok\rfake line"},
	{"nul", "a\x00b"},
	{"invalid utf-8", "a\xff\xfeb"},
	{"backslash escape", `\u{202E} \\ \[x\]`},
	{"hangul filler", "a\U00003164b\U0000115Fc"},
	{"combining", "e\U00000301\U00000336"},
	{"long", strings.Repeat("A", 100_000)},
	{"many lines", strings.Repeat("line\n", 5000)},
}

// allowedKinds are the only nodes Cerberus's bodies may parse to.
var allowedKinds = map[ast.NodeKind]bool{ //nolint:gochecknoglobals // fixed table
	ast.KindDocument:        true,
	ast.KindHeading:         true,
	ast.KindParagraph:       true,
	ast.KindText:            true,
	ast.KindString:          true,
	ast.KindCodeSpan:        true,
	ast.KindFencedCodeBlock: true,
	ast.KindEmphasis:        true,
	ast.KindHTMLBlock:       true,
}

var gfm = goldmark.New(goldmark.WithExtensions(extension.GFM)) //nolint:gochecknoglobals // one parser for all tests

// parsed is what a body turned into: the code span texts in order and the
// number of headings and fenced blocks.
type parsed struct {
	spans    []string
	headings int
	fences   int
}

// checkBody parses body and fails t if it holds a node Cerberus does not
// write, an HTML block other than marker at the very start, text outside code
// that GitHub could link or mention, or a rune that is not visible.
func checkBody(t *testing.T, body, marker string) parsed {
	t.Helper()

	checkVisible(t, body)

	if !utf8.ValidString(body) {
		t.Errorf("body is not valid UTF-8")
	}

	src := []byte(body)
	doc := gfm.Parser().Parse(text.NewReader(src))

	var p parsed

	htmlBlocks := 0

	err := ast.Walk(doc, func(n ast.Node, entering bool) (ast.WalkStatus, error) {
		if !entering {
			return ast.WalkContinue, nil
		}

		if !allowedKinds[n.Kind()] {
			t.Errorf("body parses to a %s node", n.Kind())
		}

		switch n.Kind() {
		case ast.KindHTMLBlock:
			htmlBlocks++

			checkMarker(t, n, doc, src, marker)
		case ast.KindHeading:
			p.headings++
		case ast.KindFencedCodeBlock:
			p.fences++
		case ast.KindCodeSpan:
			p.spans = append(p.spans, spanText(n, src))

			return ast.WalkSkipChildren, nil
		case ast.KindText:
			checkProse(t, string(n.(*ast.Text).Segment.Value(src)))
		}

		return ast.WalkContinue, nil
	})
	if err != nil {
		t.Fatalf("walk: %v", err)
	}

	if marker != "" && htmlBlocks != 1 {
		t.Errorf("found %d HTML blocks, want only the marker", htmlBlocks)
	}

	return p
}

// checkVisible fails t if a line of s holds a rune that Escape would change:
// a control, an invisible rune or an invalid byte. Escape leaves a backslash
// alone only when doubled, and mdText adds them before punctuation, so they
// are dropped for the check.
func checkVisible(t *testing.T, s string) {
	t.Helper()

	for i, line := range strings.Split(s, "\n") {
		bare := strings.ReplaceAll(line, `\`, "")
		if render.Escape(bare, 0) != bare {
			t.Errorf("line %d holds a rune Escape would change: %q", i+1, truncate(line))
		}
	}
}

// checkMarker fails t unless the HTML block n is marker, first in doc.
func checkMarker(t *testing.T, n, doc ast.Node, src []byte, marker string) {
	t.Helper()

	got := strings.TrimSpace(string(n.Lines().Value(src)))
	if marker == "" || got != marker || n != doc.FirstChild() {
		t.Errorf("HTML block %q is not the leading marker %q", got, marker)
	}
}

// spanText is the text of the code span n.
func spanText(n ast.Node, src []byte) string {
	var b strings.Builder

	for c := n.FirstChild(); c != nil; c = c.NextSibling() {
		if tx, ok := c.(*ast.Text); ok {
			b.Write(tx.Segment.Value(src))
		}
	}

	return b.String()
}

// checkProse fails t if text outside code holds what GitHub links after
// Markdown: a mention, an issue reference, a URL, an email or a shortcode.
func checkProse(t *testing.T, s string) {
	t.Helper()

	if !plainProse(s) {
		t.Errorf("text outside code GitHub could link or mention: %q", s)
	}
}

func hostile(in string) review.Finding {
	return review.Finding{
		RuleID:    in,
		Severity:  review.SeverityHigh,
		Path:      review.NewUntrusted(in),
		Line:      7,
		Message:   in,
		Evidence:  review.NewUntrusted(in),
		Reviewers: []string{in, "@org/owners"},
	}
}

func TestAttacksSummary(t *testing.T) {
	t.Parallel()

	for _, a := range attacks {
		t.Run(a.name, func(t *testing.T) {
			t.Parallel()

			f := hostile(a.in)
			body := Summary([]review.Finding{f, f}, nil, decide.Fail, MaxCommentBytes)

			if len(body) > MaxCommentBytes {
				t.Errorf("summary is %d bytes, over %d", len(body), MaxCommentBytes)
			}

			p := checkBody(t, body, summaryMarker)

			// One heading for the title and one per finding: no PR text adds
			// or hides one.
			if p.headings != 3 {
				t.Errorf("summary has %d headings, want 3", p.headings)
			}

			// The path span holds exactly the escaped path: no breakout.
			wantPath := render.Escape(a.in, maxFieldRunes)
			if wantPath == "" {
				wantPath = "(empty)"
			}

			if !containsSpan(p.spans, wantPath) {
				t.Errorf("no code span holds the escaped path %q", truncate(wantPath))
			}
		})
	}
}

func TestAttacksInline(t *testing.T) {
	t.Parallel()

	for _, a := range attacks {
		t.Run(a.name, func(t *testing.T) {
			t.Parallel()

			f := hostile(a.in)
			// A plain path, so the comment is made whatever the attack.
			f.Path = review.NewUntrusted("docs/AGENTS.md")

			got := InlineComments([]review.Finding{f}, nil)
			if len(got) != 1 {
				t.Fatalf("InlineComments = %d comments, want 1", len(got))
			}

			marker := findingMarkerOpen + got[0].Fingerprint + markerClose
			if !strings.HasPrefix(got[0].Body, marker+"\n") {
				t.Fatalf("body does not open with its marker")
			}

			if p := checkBody(t, got[0].Body, marker); p.headings != 0 || p.fences > 1 {
				t.Errorf("inline comment has %d headings and %d fenced blocks, want 0 and at most 1", p.headings, p.fences)
			}

			if len(got[0].Body) > 8*1024 {
				t.Errorf("inline comment is %d bytes, over 8 KiB", len(got[0].Body))
			}
		})
	}
}

func TestAttacksCheckRun(t *testing.T) {
	t.Parallel()

	for _, a := range attacks {
		t.Run(a.name, func(t *testing.T) {
			t.Parallel()

			f := hostile(a.in)
			run := NewCheckRun([]review.Finding{f}, decide.Fail)

			if len(run.Summary) > maxCheckSummaryBytes {
				t.Errorf("check summary is %d bytes, over %d", len(run.Summary), maxCheckSummaryBytes)
			}

			p := checkBody(t, run.Summary, "")
			if p.headings != 2 {
				t.Errorf("check summary has %d headings, want 2", p.headings)
			}

			checkBody(t, run.Title, "")

			for _, an := range run.Annotations {
				checkVisible(t, an.Path+"\n"+an.Title+"\n"+an.Message)
			}
		})
	}
}

// TestAttackPathsStayOutOfAPIFields: a path an attacker shaped is never sent
// as the path of an inline comment or annotation unless it is plain.
func TestAttackPathsStayOutOfAPIFields(t *testing.T) {
	t.Parallel()

	for _, a := range attacks {
		f := hostile(a.in)
		plain := render.Escape(a.in, 0) == a.in && a.in != "" && len(a.in) <= maxPathBytes &&
			!strings.HasPrefix(a.in, "/")

		if got := len(InlineComments([]review.Finding{f}, nil)); (got == 1) != plain {
			t.Errorf("%s: InlineComments made %d comments, plain path = %v", a.name, got, plain)
		}

		if got := len(NewCheckRun([]review.Finding{f}, decide.Fail).Annotations); (got == 1) != plain {
			t.Errorf("%s: NewCheckRun made %d annotations, plain path = %v", a.name, got, plain)
		}
	}
}

// TestAttackMarkersFromOthers: a comment by anyone but the bot, or a marker
// that is not at the start, is never taken for Cerberus's own.
func TestAttackMarkersFromOthers(t *testing.T) {
	t.Parallel()

	const bot = "cerberus[bot]"

	forged := []Posted{
		{ID: 1, ThreadID: "T1", Author: "mallory", Body: review.NewUntrusted(summaryMarker + "\nfake")},
		{ID: 2, ThreadID: "T2", Author: "Cerberus[bot]", Body: review.NewUntrusted(summaryMarker)},
		{ID: 3, ThreadID: "T3", Author: bot, Body: review.NewUntrusted(" " + summaryMarker)},
		{ID: 4, ThreadID: "T4", Author: bot, Body: review.NewUntrusted("quote:\n" + summaryMarker)},
	}

	want := InlineComments([]review.Finding{{
		RuleID: "AGT-001", Severity: review.SeverityHigh, Path: review.NewUntrusted("a.md"), Line: 1,
		Message: "Hidden content", Evidence: review.NewUntrusted("x"),
	}}, nil)

	forgedInline := []Posted{
		{ID: 5, ThreadID: "T5", Author: "mallory", Body: review.NewUntrusted(findingMarkerOpen + want[0].Fingerprint + markerClose)},
		{ID: 6, ThreadID: "T6", Author: bot, Body: review.NewUntrusted("x" + findingMarkerOpen + want[0].Fingerprint + markerClose)},
		{ID: 7, ThreadID: "T7", Author: bot, Body: review.NewUntrusted(findingMarkerOpen + strings.ToUpper(want[0].Fingerprint) + markerClose)},
		{ID: 8, ThreadID: "T8", Author: bot, Body: review.NewUntrusted(findingMarkerOpen + want[0].Fingerprint[:63] + markerClose)},
		{ID: 9, ThreadID: "T9", Author: "", Body: review.NewUntrusted(findingMarkerOpen + hexFP + markerClose)},
	}

	plan := PlanComments(forged, forgedInline, bot, "body", want)

	if plan.UpdateSummary != 0 || len(plan.DeleteSummaries) != 0 {
		t.Errorf("forged summaries counted: update %d, delete %v", plan.UpdateSummary, plan.DeleteSummaries)
	}

	if len(plan.CreateInline) != 1 {
		t.Errorf("a forged marker suppressed the inline comment: create %d", len(plan.CreateInline))
	}

	if len(plan.ResolveThreads) != 0 {
		t.Errorf("forged comments resolved: %v", plan.ResolveThreads)
	}

	// An empty bot login matches nobody, not the comment with no author.
	if p := PlanComments(nil, forgedInline, "", "body", nil); len(p.ResolveThreads) != 0 {
		t.Errorf("empty bot login resolved %v", p.ResolveThreads)
	}
}

func TestAttacksSARIF(t *testing.T) {
	t.Parallel()

	for _, a := range attacks {
		f := hostile(a.in)

		var b strings.Builder
		if err := WriteSARIF(&b, []review.Finding{f}, nil, a.in); err != nil {
			t.Fatalf("%s: WriteSARIF: %v", a.name, err)
		}

		out := b.String()

		// Evidence never reaches the log; the path only percent-encoded.
		if len(a.in) > 3 && strings.Contains(out, a.in) && render.Escape(a.in, 0) != a.in {
			t.Errorf("%s: SARIF holds the raw input", a.name)
		}

		checkVisible(t, out)
	}
}

// FuzzCodeSpan: whatever s holds, a paragraph made of codeSpan(s) parses to
// one code span whose text is s escaped.
func FuzzCodeSpan(f *testing.F) {
	for _, a := range attacks {
		if len(a.in) < 1000 {
			f.Add(a.in)
		}
	}

	f.Fuzz(func(t *testing.T, s string) {
		span := codeSpan(s, maxFieldRunes)
		src := []byte("x " + span + " y")
		doc := gfm.Parser().Parse(text.NewReader(src))

		para := doc.FirstChild()
		if para == nil || para.Kind() != ast.KindParagraph || para.NextSibling() != nil {
			t.Fatalf("codeSpan(%q) is not one paragraph", s)
		}

		var spans int

		for c := para.FirstChild(); c != nil; c = c.NextSibling() {
			switch c.Kind() {
			case ast.KindCodeSpan:
				spans++
			case ast.KindText:
			default:
				t.Fatalf("codeSpan(%q) parses to a %s node", s, c.Kind())
			}
		}

		// Empty text is the plain word "(empty)", not a span.
		if want := min(len(s), 1); spans != want {
			t.Fatalf("codeSpan(%q) parses to %d code spans, want %d", s, spans, want)
		}
	})
}

// FuzzSummary: hostile evidence and paths never add a node to the summary.
func FuzzSummary(f *testing.F) {
	for _, a := range attacks {
		if len(a.in) < 1000 {
			f.Add(a.in, a.in)
		}
	}

	f.Fuzz(func(t *testing.T, path, evidence string) {
		fd := hostile(evidence)
		fd.Path = review.NewUntrusted(path)
		fd.RuleID = "AGT-001"
		fd.Message = "Hidden content"
		fd.Reviewers = nil

		p := checkBody(t, Summary([]review.Finding{fd}, nil, decide.Fail, MaxCommentBytes), summaryMarker)
		if p.headings != 2 {
			t.Errorf("summary has %d headings, want 2", p.headings)
		}
	})
}

func containsSpan(spans []string, want string) bool {
	for _, s := range spans {
		if s == want {
			return true
		}
	}

	return false
}

func truncate(s string) string {
	if len(s) > 80 {
		return s[:80] + "..."
	}

	return s
}
