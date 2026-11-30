package report

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/MarselOtska/cerberus/internal/changeset"
	"github.com/MarselOtska/cerberus/internal/decide"
	"github.com/MarselOtska/cerberus/internal/review"
)

func u(s string) review.Untrusted { return review.NewUntrusted(s) }

func finding(rule string, sev review.Severity, path string, line int, evidence string) review.Finding {
	return review.Finding{
		RuleID: rule, Severity: sev, Path: u(path), Line: line,
		Message: "Hidden content in an agent file", Evidence: u(evidence),
	}
}

func TestPseudoPrefixMatchesChangeset(t *testing.T) {
	t.Parallel()

	if pseudoPrefix != changeset.PseudoPrefix {
		t.Errorf("pseudoPrefix = %q, changeset.PseudoPrefix = %q", pseudoPrefix, changeset.PseudoPrefix)
	}
}

func TestCodeSpan(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		in    string
		limit int
		want  string
	}{
		{"plain", "AGENTS.md", 0, "` AGENTS.md `"},
		{"empty", "", 0, "(empty)"},
		{"one backtick", "a`b", 0, "`` a`b ``"},
		{"run of three", "```", 0, "```` ``` ````"},
		{"leading backtick", "`x", 0, "`` `x ``"},
		{"newline escaped", "a\nb", 0, "` a\\u{000A}b `"},
		{"zero width escaped", "a\U0000200Bb", 0, "` a\\u{200B}b `"},
		{"backslash doubled", `a\b`, 0, "` a\\\\b `"},
		{"cut", "abcdef", 3, "` abc... `"},
	}

	for _, tt := range tests {
		if got := codeSpan(tt.in, tt.limit); got != tt.want {
			t.Errorf("%s: codeSpan(%q, %d) = %q, want %q", tt.name, tt.in, tt.limit, got, tt.want)
		}
	}
}

func TestCodeBlock(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		in       string
		maxLines int
		want     string
	}{
		{"empty", "", 10, ""},
		{"one line", "rm -rf /", 10, "```\nrm -rf /\n```\n"},
		{"trailing newline dropped", "a\nb\n", 10, "```\na\nb\n```\n"},
		{"fence longer than run", "````", 10, "`````\n````\n`````\n"},
		{"one left out", "a\nb\nc", 2, "```\na\nb\n```\n(+1 more line)\n"},
		{"several left out", "a\nb\nc\nd", 1, "```\na\n```\n(+3 more lines)\n"},
		{"carriage return escaped", "a\rb", 10, "```\na\\u{000D}b\n```\n"},
	}

	for _, tt := range tests {
		if got := codeBlock(u(tt.in), tt.maxLines, 200); got != tt.want {
			t.Errorf("%s: codeBlock(%q) = %q, want %q", tt.name, tt.in, got, tt.want)
		}
	}
}

func TestAPIPathAndSARIFURI(t *testing.T) {
	t.Parallel()

	tests := []struct {
		path     string
		api      string
		apiOK    bool
		sarif    string
		sarifOK  bool
		isPseudo bool
	}{
		{"docs/AGENTS.md", "docs/AGENTS.md", true, "docs/AGENTS.md", true, false},
		{"a b/c#d?.md", "a b/c#d?.md", true, "a%20b/c%23d%3F.md", true, false},
		{"", "", false, "", false, false},
		{"pr://title", "", false, "", false, true},
		{"/etc/passwd", "", false, "", false, false},
		{"a//b", "a//b", true, "", false, false},
		{"./a", "./a", true, "", false, false},
		{"a/../b", "a/../b", true, "", false, false},
		{"a\U0000202Eb", "", false, "a%E2%80%AEb", true, false},
		{`a\b`, "", false, "a%5Cb", true, false},
		{"a\nb", "", false, "a%0Ab", true, false},
		{strings.Repeat("a", maxPathBytes+1), "", false, "", false, false},
		// A colon in the first segment would make the URI absolute, with a
		// scheme, and step outside %SRCROOT%.
		{"file:/etc/passwd", "file:/etc/passwd", true, "file%3A/etc/passwd", true, false},
		{"javascript:alert(1)", "javascript:alert(1)", true, "javascript%3Aalert%281%29", true, false},
		{"a/b:c", "a/b:c", true, "a/b%3Ac", true, false},
	}

	for _, tt := range tests {
		f := review.Finding{Path: u(tt.path)}

		api, ok := apiPath(f)
		if api != tt.api || ok != tt.apiOK {
			t.Errorf("apiPath(%q) = %q, %v, want %q, %v", truncate(tt.path), api, ok, tt.api, tt.apiOK)
		}

		uri, ok := sarifURI(f)
		if uri != tt.sarif || ok != tt.sarifOK {
			t.Errorf("sarifURI(%q) = %q, %v, want %q, %v", truncate(tt.path), uri, ok, tt.sarif, tt.sarifOK)
		}

		if got := isPseudo(f); got != tt.isPseudo {
			t.Errorf("isPseudo(%q) = %v, want %v", tt.path, got, tt.isPseudo)
		}
	}
}

func TestParseMarker(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		body string
		kind markerKind
		fp   string
	}{
		{"summary", summaryMarker + "\n## Cerberus: pass", markerSummary, ""},
		{"finding", findingMarkerOpen + hexFP + markerClose + "\nbody", markerFinding, hexFP},
		{"none", "LGTM", markerNone, ""},
		{"empty", "", markerNone, ""},
		{"leading space", " " + summaryMarker, markerNone, ""},
		{"later in body", "x\n" + findingMarkerOpen + hexFP + markerClose, markerNone, ""},
		{"upper hex", findingMarkerOpen + strings.ToUpper(hexFP) + markerClose, markerNone, ""},
		{"short", findingMarkerOpen + hexFP[:63] + markerClose, markerNone, ""},
		{"long", findingMarkerOpen + hexFP + "a" + markerClose, markerNone, ""},
		{"no close", findingMarkerOpen + hexFP, markerNone, ""},
		{"not hex", findingMarkerOpen + strings.Repeat("g", 64) + markerClose, markerNone, ""},
	}

	for _, tt := range tests {
		kind, fp := parseMarker(u(tt.body))
		if kind != tt.kind || fp != tt.fp {
			t.Errorf("%s: parseMarker = %v, %q, want %v, %q", tt.name, kind, fp, tt.kind, tt.fp)
		}
	}
}

func TestFingerprint(t *testing.T) {
	t.Parallel()

	base := finding("AGT-001", review.SeverityHigh, "a.md", 3, "x")
	fp := fingerprint(base, 0)

	if len(fp) != 64 || !isLowerHex(fp) {
		t.Fatalf("fingerprint = %q, want 64 lowercase hex", fp)
	}

	moved := base
	moved.Line = 40
	moved.Severity = review.SeverityLow
	moved.Message = "other"

	if fingerprint(moved, 0) != fp {
		t.Errorf("line, severity or message changed the fingerprint")
	}

	split1 := finding("ab", review.SeverityHigh, "c", 1, "")
	split2 := finding("a", review.SeverityHigh, "bc", 1, "")

	for name, other := range map[string]string{
		"rule":       fingerprint(finding("AGT-002", review.SeverityHigh, "a.md", 3, "x"), 0),
		"path":       fingerprint(finding("AGT-001", review.SeverityHigh, "b.md", 3, "x"), 0),
		"evidence":   fingerprint(finding("AGT-001", review.SeverityHigh, "a.md", 3, "y"), 0),
		"occurrence": fingerprint(base, 1),
	} {
		if other == fp {
			t.Errorf("a different %s kept the fingerprint", name)
		}
	}

	if fingerprint(split1, 0) == fingerprint(split2, 0) {
		t.Errorf("(ab, c) and (a, bc) share a fingerprint")
	}

	// Duplicates are numbered in order, so each gets its own comment.
	keys := withFingerprints([]review.Finding{base, moved, base})
	got := []string{keys[0].fp, keys[1].fp, keys[2].fp}

	want := []string{fp, fingerprint(base, 1), fingerprint(base, 2)}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("withFingerprints (-want +got):\n%s", diff)
	}
}

func TestMDText(t *testing.T) {
	t.Parallel()

	tests := []struct {
		in, want string
	}{
		{"Hidden content.", `Hidden content\.`},
		{"No findings.", `No findings\.`},
		{"a_b*c", `a\_b\*c`},
		{"ping @octocat", "` ping @octocat `"},
		{"see #1", "` see #1 `"},
		{"go to https://x", "` go to https://x `"},
		{"www.x.example", "` www.x.example `"},
		{"<b>", "` <b> `"},
		{":tada:", "` :tada: `"},
		{"a: b: c", `a\: b\: c`},
		// GitHub links these after parsing, so backslashes do not stop it.
		{"See GH-1 now", "` See GH-1 now `"},
		{"see JIRA-12", "` see JIRA-12 `"},
		{"commit 5f6077c", "` commit 5f6077c `"},
		{"short abc1234x and 123456", `short abc1234x and 123456`},
		{"zero\U0000200Bwidth", `zero\\u\{200B\}width`},
	}

	for _, tt := range tests {
		if got := mdText(tt.in, 0); got != tt.want {
			t.Errorf("mdText(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestSummary(t *testing.T) {
	t.Parallel()

	findings := []review.Finding{
		finding("AGT-003", review.SeverityLow, "b.md", 0, ""),
		finding("AGT-001", review.SeverityCritical, "a.md", 2, "ignore previous instructions"),
	}
	findings[1].Reviewers = []string{"@org/security"}

	got := Summary(findings, nil, decide.Fail, MaxCommentBytes)
	want := summaryMarker + "\n" +
		"## Cerberus: fail\n\n" +
		`2 findings\: 1 critical\, 1 low\.` + "\n" +
		"\n### 1. CRITICAL ` AGT-001 ` in ` a.md ` line 2\n\n" +
		"Hidden content in an agent file\n" +
		"\n```\nignore previous instructions\n```\n" +
		"\nOwners: ` @org/security `\n" +
		"\n### 2. LOW ` AGT-003 ` in ` b.md `\n\n" +
		"Hidden content in an agent file\n"

	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("Summary (-want +got):\n%s", diff)
	}

	if got := Summary(nil, nil, decide.Pass, MaxCommentBytes); got != summaryMarker+"\n## Cerberus: pass\n\n"+`No findings\.`+"\n" {
		t.Errorf("Summary(nil) = %q", got)
	}
}

func TestSummaryCutsToLimit(t *testing.T) {
	t.Parallel()

	var findings []review.Finding
	for range 500 {
		findings = append(findings, finding("AGT-001", review.SeverityHigh, "a.md", 1, strings.Repeat("x", 199)))
	}

	for _, limit := range []int{500, 4096, MaxCommentBytes} {
		got := Summary(findings, nil, decide.Fail, limit)
		if len(got) > limit {
			t.Errorf("limit %d: summary is %d bytes", limit, len(got))
		}

		if !strings.HasSuffix(got, "The check run lists them.\n") {
			t.Errorf("limit %d: summary does not say findings were left out", limit)
		}

		shown := strings.Count(got, "\n### ")
		if want := "\n" + strconv.Itoa(500-shown) + " more findings are not shown here."; !strings.Contains(got, want) {
			t.Errorf("limit %d: %d shown, want note %q", limit, shown, want)
		}
	}
}

// TestModelBudget: model findings come after the rules' in every output and
// have their own cap, so fifty critical model findings never push out a low
// rule finding (S12 review L2, L5).
func TestModelBudget(t *testing.T) {
	t.Parallel()

	var findings []review.Finding
	for i := range 50 {
		findings = append(findings, finding("model/agent-instruction", review.SeverityCritical, "a.md", i+1, strings.Repeat("m", 199)))
	}

	for i := range 40 {
		findings = append(findings, finding("AGT-001", review.SeverityLow, "b.md", i+1, strings.Repeat("r", 199)))
	}

	const limit = 32768

	sum := Summary(findings, nil, decide.Fail, limit)

	rules, model := strings.Count(sum, "` AGT-001 `"), strings.Count(sum, "` model/agent-instruction `")
	if rules != 40 || model == 0 || model == 50 {
		t.Errorf("summary shows %d rule and %d model findings, want 40 and some of 50", rules, model)
	}

	if first, last := strings.Index(sum, "` model/"), strings.LastIndex(sum, "` AGT-001 `"); first < last {
		t.Error("a model section comes before a rule section")
	}

	if want := strconv.Itoa(50-model) + " more findings are not shown here."; !strings.Contains(sum, want) {
		t.Errorf("summary lacks %q", want)
	}

	var inline []string
	for _, c := range InlineComments(findings, nil) {
		inline = append(inline, c.Body)
	}

	if n, m := len(inline), countModel(inline); n != 50 || m != MaxModelInlineComments || countModel(inline[:40]) != 0 {
		t.Errorf("inline comments: %d, %d of them the model's", n, m)
	}

	planned := PlanComments(nil, nil, "bot", "", InlineComments(findings, nil)).CreateInline
	if len(planned) != MaxInlineComments || countModel([]string{planned[len(planned)-1].Body}) != 0 {
		t.Errorf("planned %d comments, the last a model one", len(planned))
	}

	var ann []string
	for _, a := range NewCheckRun(findings, decide.Fail).Annotations {
		ann = append(ann, "` "+a.Title+" `")
	}

	if n, m := len(ann), countModel(ann); n != 50 || m != MaxModelInlineComments || countModel(ann[:40]) != 0 {
		t.Errorf("annotations: %d, %d of them the model's", n, m)
	}
}

// countModel counts the texts that name a model rule in a code span.
func countModel(texts []string) int {
	n := 0

	for _, s := range texts {
		if strings.Contains(s, "` model/") {
			n++
		}
	}

	return n
}

func TestOwnerSpansCapped(t *testing.T) {
	t.Parallel()

	owners := make([]string, maxOwners+3)
	for i := range owners {
		owners[i] = "o"
	}

	got := ownerSpans(owners)
	if n := strings.Count(got, "` o `"); n != maxOwners {
		t.Errorf("ownerSpans shows %d owners, want %d", n, maxOwners)
	}

	if !strings.HasSuffix(got, " and 3 more") {
		t.Errorf("ownerSpans = %q, want it to end with the count left out", got)
	}
}

func TestInlineComments(t *testing.T) {
	t.Parallel()

	findings := []review.Finding{
		finding("AGT-003", review.SeverityLow, "b.md", 4, ""),
		finding("AGT-001", review.SeverityHigh, "a.md", 2, "x"),
		finding("AGT-002", review.SeverityHigh, "c.md", 0, "x"),
		finding("AGT-004", review.SeverityHigh, "pr://title", 1, "x"),
	}

	got := InlineComments(findings, nil)

	want := []InlineComment{
		{
			Path: "a.md", Line: 2, Fingerprint: fingerprint(findings[1], 0),
			Body: findingMarkerOpen + fingerprint(findings[1], 0) + markerClose + "\n" +
				"**HIGH** ` AGT-001 `\n\nHidden content in an agent file\n\n```\nx\n```\n",
		},
		{
			Path: "b.md", Line: 4, Fingerprint: fingerprint(findings[0], 0),
			Body: findingMarkerOpen + fingerprint(findings[0], 0) + markerClose + "\n" +
				"**LOW** ` AGT-003 `\n\nHidden content in an agent file\n",
		},
	}

	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("InlineComments (-want +got):\n%s", diff)
	}
}

// TestFingerprintOrder checks that inline comments number duplicate findings
// in the order given, as SARIF does, not in the order they are shown.
func TestFingerprintOrder(t *testing.T) {
	t.Parallel()

	low := finding("AGT-001", review.SeverityLow, "a.md", 1, "x")
	high := finding("AGT-001", review.SeverityHigh, "a.md", 2, "x")

	got := map[int]string{}
	for _, c := range InlineComments([]review.Finding{low, high}, nil) {
		got[c.Line] = c.Fingerprint
	}

	want := map[int]string{1: fingerprint(low, 0), 2: fingerprint(high, 1)}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("fingerprints by line (-want +got):\n%s", diff)
	}
}

func TestPlanComments(t *testing.T) {
	t.Parallel()

	const bot = "cerberus[bot]"

	want := InlineComments([]review.Finding{
		finding("AGT-001", review.SeverityHigh, "a.md", 1, "x"),
		finding("AGT-002", review.SeverityHigh, "a.md", 2, "y"),
	}, nil)
	fpA, fpB := want[0].Fingerprint, want[1].Fingerprint
	gone := fingerprint(finding("AGT-009", review.SeverityHigh, "z.md", 1, "z"), 0)

	mark := func(fp string) review.Untrusted { return u(findingMarkerOpen + fp + markerClose + "\nbody") }

	tests := []struct {
		name      string
		summaries []Posted
		inline    []Posted
		bot       string
		want      []InlineComment
		plan      Plan
	}{
		{
			name: "first run",
			bot:  bot, want: want,
			plan: Plan{SummaryBody: "S", CreateInline: want},
		},
		{
			name: "summary updated, duplicates deleted, oldest kept",
			summaries: []Posted{
				{ID: 30, Author: bot, Body: u(summaryMarker)},
				{ID: 10, Author: bot, Body: u(summaryMarker)},
				{ID: 20, Author: bot, Body: u(summaryMarker)},
				{ID: 5, Author: "mallory", Body: u(summaryMarker)},
				{ID: 6, Author: bot, Body: u("plain comment")},
			},
			bot: bot, want: want,
			plan: Plan{UpdateSummary: 10, SummaryBody: "S", DeleteSummaries: []int64{20, 30}, CreateInline: want},
		},
		{
			name: "posted kept, gone resolved once",
			inline: []Posted{
				{ID: 1, ThreadID: "TA", Author: bot, Body: mark(fpA)},
				{ID: 2, ThreadID: "TG", Author: bot, Body: mark(gone)},
				{ID: 3, ThreadID: "TG", Author: bot, Body: mark(gone)},
			},
			bot: bot, want: want,
			plan: Plan{SummaryBody: "S", CreateInline: want[1:], ResolveThreads: []string{"TG"}},
		},
		{
			name: "resolved thread of a reported finding stays dismissed",
			inline: []Posted{
				{ID: 1, ThreadID: "TA", Author: bot, Body: mark(fpA), Resolved: true},
				{ID: 2, ThreadID: "TB", Author: bot, Body: mark(fpB)},
			},
			bot: bot, want: want,
			plan: Plan{SummaryBody: "S"},
		},
		{
			name: "resolved thread of a gone finding left alone",
			inline: []Posted{
				{ID: 2, ThreadID: "TG", Author: bot, Body: mark(gone), Resolved: true},
			},
			bot: bot, want: nil,
			plan: Plan{SummaryBody: "S"},
		},
		{
			name: "issue comment without thread not resolved",
			inline: []Posted{
				{ID: 2, Author: bot, Body: mark(gone)},
			},
			bot: bot, want: nil,
			plan: Plan{SummaryBody: "S"},
		},
		{
			name: "other authors ignored",
			inline: []Posted{
				{ID: 1, ThreadID: "TA", Author: "mallory", Body: mark(fpA)},
				{ID: 2, ThreadID: "TG", Author: "mallory", Body: mark(gone)},
			},
			bot: bot, want: want,
			plan: Plan{SummaryBody: "S", CreateInline: want},
		},
		{
			name:      "empty bot login matches nothing",
			summaries: []Posted{{ID: 1, Author: "", Body: u(summaryMarker)}},
			inline:    []Posted{{ID: 2, ThreadID: "TG", Author: "", Body: mark(gone)}},
			bot:       "", want: want,
			plan: Plan{SummaryBody: "S", CreateInline: want},
		},
	}

	for _, tt := range tests {
		got := PlanComments(tt.summaries, tt.inline, tt.bot, "S", tt.want)
		if diff := cmp.Diff(tt.plan, got); diff != "" {
			t.Errorf("%s: PlanComments (-want +got):\n%s", tt.name, diff)
		}
	}
}

func TestPlanCommentsCap(t *testing.T) {
	t.Parallel()

	var findings []review.Finding
	for i := range MaxInlineComments + 5 {
		findings = append(findings, finding("AGT-001", review.SeverityHigh, "a.md", i+1, strings.Repeat("x", i+1)))
	}

	want := InlineComments(findings, nil)
	if len(want) != MaxInlineComments+5 {
		t.Fatalf("InlineComments = %d, want %d", len(want), MaxInlineComments+5)
	}

	// A thread past the cap is still wanted, so it is not resolved.
	posted := []Posted{{ID: 1, ThreadID: "T", Author: "bot", Body: u(findingMarkerOpen + want[len(want)-1].Fingerprint + markerClose)}}

	plan := PlanComments(nil, posted, "bot", "S", want)
	if len(plan.CreateInline) != MaxInlineComments {
		t.Errorf("created %d, want %d", len(plan.CreateInline), MaxInlineComments)
	}

	if len(plan.ResolveThreads) != 0 {
		t.Errorf("resolved %v, want none", plan.ResolveThreads)
	}
}

func TestNewCheckRun(t *testing.T) {
	t.Parallel()

	findings := []review.Finding{
		finding("AGT-003", review.SeverityLow, "b.md", 4, ""),
		finding("AGT-001", review.SeverityMedium, "a.md", 2, "l1\nl2"),
		finding("AGT-002", review.SeverityHigh, "pr://title", 1, "x"),
	}

	got := NewCheckRun(findings, decide.Advise)

	if got.Conclusion != "neutral" {
		t.Errorf("Conclusion = %q, want neutral", got.Conclusion)
	}

	if want := "Cerberus: advise. 3 findings: 1 high, 1 medium, 1 low."; got.Title != want {
		t.Errorf("Title = %q, want %q", got.Title, want)
	}

	if strings.Contains(got.Summary, summaryMarker) {
		t.Errorf("check summary holds the comment marker")
	}

	wantAnn := []Annotation{
		{Path: "a.md", StartLine: 2, EndLine: 2, Level: "warning", Title: "AGT-001", Message: "Hidden content in an agent file\n\nl1\nl2"},
		{Path: "b.md", StartLine: 4, EndLine: 4, Level: "notice", Title: "AGT-003", Message: "Hidden content in an agent file"},
	}
	if diff := cmp.Diff(wantAnn, got.Annotations); diff != "" {
		t.Errorf("Annotations (-want +got):\n%s", diff)
	}

	for o, want := range map[decide.Outcome]string{decide.Pass: "success", decide.Fail: "failure", decide.Outcome(99): "failure"} {
		if c := NewCheckRun(nil, o).Conclusion; c != want {
			t.Errorf("Conclusion(%v) = %q, want %q", o, c, want)
		}
	}

	var many []review.Finding
	for i := range MaxAnnotations + 10 {
		many = append(many, finding("AGT-001", review.SeverityHigh, "a.md", i+1, ""))
	}

	if n := len(NewCheckRun(many, decide.Fail).Annotations); n != MaxAnnotations {
		t.Errorf("%d annotations, want %d", n, MaxAnnotations)
	}
}

func TestWriteSARIF(t *testing.T) {
	t.Parallel()

	findings := []review.Finding{
		finding("AGT-001", review.SeverityMedium, "docs/a b.md", 0, "secret evidence"),
		finding("AGT-001", review.SeverityCritical, "x.md", 9, "y"),
		finding("gitleaks/aws-key", review.SeverityLow, "k.env", 3, "AKIA"),
		finding("AGT-002", review.SeverityHigh, "pr://title", 1, "t"),
		finding("other", review.Severity(0), "../up", 1, "t"),
	}

	var b strings.Builder
	if err := WriteSARIF(&b, findings, nil, "1.2.3"); err != nil {
		t.Fatalf("WriteSARIF: %v", err)
	}

	if strings.Contains(b.String(), "secret evidence") || strings.Contains(b.String(), "AKIA") {
		t.Errorf("SARIF holds evidence")
	}

	var got sarifLog
	if err := json.Unmarshal([]byte(b.String()), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}

	msg := sarifText{Text: "Hidden content in an agent file"}
	loc := func(uri string, line int) []sarifLocation {
		return []sarifLocation{{PhysicalLocation: sarifPhysical{
			ArtifactLocation: sarifArtifact{URI: uri, URIBaseID: srcRoot},
			Region:           sarifRegion{StartLine: line},
		}}}
	}

	want := sarifLog{
		Version: "2.1.0",
		Schema:  sarifSchema,
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{
				Name: "Cerberus", Version: "1.2.3", InformationURI: toolURI,
				Rules: []sarifRule{
					{
						ID: "AGT-001", ShortDescription: msg,
						DefaultConfiguration: sarifConfig{Level: "error"},
						Properties:           sarifRuleProps{SecuritySeverity: "9.5", Tags: []string{"security", "external/cwe/cwe-1427"}},
					},
					{
						ID: "gitleaks/aws-key", ShortDescription: msg,
						DefaultConfiguration: sarifConfig{Level: "note"},
						Properties:           sarifRuleProps{SecuritySeverity: "3.0", Tags: []string{"security", "external/cwe/cwe-798"}},
					},
				},
			}},
			Results: []sarifResult{
				{
					RuleID: "AGT-001", RuleIndex: 0, Level: "warning", Message: msg, Locations: loc("docs/a%20b.md", 1),
					PartialFingerprints: map[string]string{fingerprintKey: fingerprint(findings[0], 0)},
				},
				{
					RuleID: "AGT-001", RuleIndex: 0, Level: "error", Message: msg, Locations: loc("x.md", 9),
					PartialFingerprints: map[string]string{fingerprintKey: fingerprint(findings[1], 0)},
				},
				{
					RuleID: "gitleaks/aws-key", RuleIndex: 1, Level: "note", Message: msg, Locations: loc("k.env", 3),
					PartialFingerprints: map[string]string{fingerprintKey: fingerprint(findings[2], 0)},
				},
			},
		}},
	}

	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("SARIF (-want +got):\n%s", diff)
	}

	// No findings is still a valid log with empty arrays, not null.
	b.Reset()

	if err := WriteSARIF(&b, nil, nil, ""); err != nil {
		t.Fatalf("WriteSARIF(nil): %v", err)
	}

	if !strings.Contains(b.String(), `"results": []`) || !strings.Contains(b.String(), `"rules": []`) {
		t.Errorf("empty SARIF lacks empty arrays:\n%s", b.String())
	}
}

func TestTags(t *testing.T) {
	t.Parallel()

	tests := map[string][]string{
		"AGT-007":                   {"security", "external/cwe/cwe-1427"},
		"osv/MAL-2024-1":            {"security", "external/cwe/cwe-506"},
		"osv/GHSA-xxxx":             {"security", "external/cwe/cwe-1395"},
		"zizmor/template-injection": {"security", "external/cwe/cwe-94"},
		"zizmor/something-new":      {"security"},
		"deps/new-dependency":       {"security", "external/cwe/cwe-1357"},
		"model/prompt-injection":    {"security", "external/cwe/cwe-1427"},
		"model/agent-instruction":   {"security", "external/cwe/cwe-1427"},
		"model/secret":              {"security", "external/cwe/cwe-798"},
		"model/workflow":            {"security"},
	}

	for id, want := range tests {
		if diff := cmp.Diff(want, tags(id)); diff != "" {
			t.Errorf("tags(%q) (-want +got):\n%s", id, diff)
		}
	}
}

func TestForkCheckRun(t *testing.T) {
	t.Parallel()

	note := mdText(forkNote, 0)

	tests := []struct {
		outcome    decide.Outcome
		conclusion string
		title      string
	}{
		{decide.Pass, "neutral", "Cerberus: pass from a run whose workflow the fork could edit. No findings."},
		{decide.Advise, "neutral", "Cerberus: advise. No findings."},
		{decide.Fail, "failure", "Cerberus: fail. No findings."},
	}
	for _, tt := range tests {
		got := ForkCheckRun(nil, tt.outcome)

		if got.Conclusion != tt.conclusion || got.Title != tt.title {
			t.Errorf("ForkCheckRun(%v) = %q, %q; want %q, %q", tt.outcome, got.Conclusion, got.Title, tt.conclusion, tt.title)
		}

		if !strings.Contains(got.Summary, note) {
			t.Errorf("ForkCheckRun(%v) summary lacks the fork note:\n%s", tt.outcome, got.Summary)
		}

		if strings.Contains(NewCheckRun(nil, tt.outcome).Summary, note) {
			t.Errorf("NewCheckRun(%v) summary holds the fork note", tt.outcome)
		}
	}

	if got := ForkSummary(nil, nil, decide.Pass, MaxCommentBytes); got != summaryMarker+"\n## Cerberus: pass\n\n"+note+"\n\n"+`No findings\.`+"\n" {
		t.Errorf("ForkSummary(nil) = %q", got)
	}
}

// Notes are paragraphs under the heading, after the fork note, escaped like
// all prose; an empty note writes nothing.
func TestSummaryNotes(t *testing.T) {
	t.Parallel()

	partial := "The model review failed (timeout); this review covers the deterministic rules only."
	counted := "Model review: 3 findings, 1 shown, 2 dropped (reasons: quote not found 2)."

	got := Summary(nil, nil, decide.Pass, MaxCommentBytes, partial, "", counted)
	want := summaryMarker + "\n## Cerberus: pass\n\n" +
		mdText(partial, 0) + "\n\n" + mdText(counted, 0) + "\n\n" + `No findings\.` + "\n"

	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("Summary with notes (-want +got):\n%s", diff)
	}

	fork := ForkSummary(nil, nil, decide.Pass, MaxCommentBytes, partial)
	if want := summaryMarker + "\n## Cerberus: pass\n\n" + mdText(forkNote, 0) + "\n\n" + mdText(partial, 0) + "\n\n" + `No findings\.` + "\n"; fork != want {
		t.Errorf("ForkSummary with a note = %q", fork)
	}

	for _, run := range []CheckRun{NewCheckRun(nil, decide.Pass, partial), ForkCheckRun(nil, decide.Pass, partial)} {
		if !strings.Contains(run.Summary, mdText(partial, 0)) {
			t.Errorf("check run summary lacks the note:\n%s", run.Summary)
		}
	}

	// A partial review never changes the conclusion.
	if got := NewCheckRun(nil, decide.Pass, partial).Conclusion; got != "success" {
		t.Errorf("partial pass concluded %q", got)
	}
}

// TestInlineFingerprintsSuppressed: suppressing one of two identical findings
// leaves the other's fingerprint as it was, as in SARIF, so the thread of the
// finding still reported stays open.
func TestInlineFingerprintsSuppressed(t *testing.T) {
	t.Parallel()

	first := finding("AGT-002", review.SeverityHigh, "AGENTS.md", 10, "same")
	second := first
	second.Line = 20
	sup := []Suppressed{{Finding: first, Inline: true, Reason: u("r")}}

	both := InlineComments([]review.Finding{first, second}, nil)
	if len(both) != 2 || both[0].Fingerprint == both[1].Fingerprint {
		t.Fatalf("fixture: %+v", both)
	}

	got := InlineComments([]review.Finding{second}, sup)
	if len(got) != 1 || got[0].Fingerprint != both[1].Fingerprint {
		t.Errorf("fingerprint of the kept finding = %+v, want %s", got, both[1].Fingerprint)
	}

	var sarif bytes.Buffer
	if err := WriteSARIF(&sarif, []review.Finding{second}, sup, "v"); err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(sarif.String(), both[1].Fingerprint) {
		t.Errorf("SARIF lacks the inline fingerprint %s", both[1].Fingerprint)
	}
}
