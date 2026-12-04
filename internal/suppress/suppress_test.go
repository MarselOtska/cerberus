package suppress_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/MarselOtska/cerberus/internal/changeset"
	"github.com/MarselOtska/cerberus/internal/review"
	"github.com/MarselOtska/cerberus/internal/suppress"
)

type mapTree map[string]string

func (t mapTree) File(path review.Untrusted) (review.Untrusted, bool) {
	c, ok := t[path.Raw()]

	return review.NewUntrusted(c), ok
}

func u(s string) review.Untrusted { return review.NewUntrusted(s) }

func TestValidRule(t *testing.T) {
	t.Parallel()

	tests := []struct {
		id   string
		want error
	}{
		{"AGT-001", nil},
		{"AGT-006", nil},
		{"AGT-008", nil},
		{"WF-AI", nil},
		{"DEP-001", nil},
		{"wf-ai", suppress.ErrRule},
		{"WF-AI2", suppress.ErrRule},
		{"DEP-1", suppress.ErrRule},
		{"DEP-0001", suppress.ErrRule},
		{"deps/no-lockfile", nil},
		{"deps/unsupported", nil},
		{"osv/GHSA-abcd-1234", nil},
		{"osv/MAL-2024-1", nil},
		{"zizmor/template-injection", nil},
		{"actionlint/expression", nil},
		{"gitleaks/aws-access-token", nil},
		{"gitleaks/not-scanned", nil},
		{"", suppress.ErrRule},
		{"AGT-1", suppress.ErrRule},
		{"AGT-0001", suppress.ErrRule},
		{"AGT-*", suppress.ErrRule},
		{"agt-001", suppress.ErrRule},
		{"model/secret", suppress.ErrRule},
		{"model/*", suppress.ErrRule},
		{"zizmor/*", suppress.ErrRule},
		{"zizmor/", suppress.ErrRule},
		{"zizmor/Upper", suppress.ErrRule},
		{"osv/", suppress.ErrRule},
		{"osv/a_b", suppress.ErrRule},
		{"deps/other", suppress.ErrRule},
		{"semgrep/x", suppress.ErrRule},
		{"*", suppress.ErrRule},
		{"gitleaks/" + strings.Repeat("a", 65), suppress.ErrRule},
		{"gitleaks/" + strings.Repeat("a", 64), nil},
		{"actionlint/" + strings.Repeat("a", 64), nil},
		{"osv/" + strings.Repeat("A", 64), nil},
		{"osv/" + strings.Repeat("A", 65), suppress.ErrRule},
		{"AGT-001 ", suppress.ErrRule},
		// Each edge of each byte class.
		{"AGT-009", nil},
		{"AGT-00/", suppress.ErrRule},
		{"AGT-00:", suppress.ErrRule},
		{"zizmor/az09-", nil},
		{"zizmor/a`", suppress.ErrRule},
		{"zizmor/a{", suppress.ErrRule},
		{"osv/AZaz09-", nil},
		{"osv/A@", suppress.ErrRule},
		{"osv/A[", suppress.ErrRule},
	}

	for _, tc := range tests {
		if got := suppress.ValidRule(tc.id); !errors.Is(got, tc.want) {
			t.Errorf("ValidRule(%q) = %v, want %v", tc.id, got, tc.want)
		}
	}
}

func TestValidPath(t *testing.T) {
	t.Parallel()

	tests := []struct {
		path string
		ok   bool
	}{
		{"docs/examples/", true},
		{"docs/a.md", true},
		{"AGENTS.md", true},
		{".github/workflows/ci.yml", true},
		{"", false},
		{"/", false},
		{"/etc/passwd", false},
		{"docs/../x", false},
		{"../x", false},
		{"docs/..", false},
		{"./x", false},
		{"docs//x", false},
		{"docs/*.md", false},
		{"docs/?.md", false},
		{"docs\\a.md", false},
		{"docs/a\x00.md", false},
		{"docs/a\n.md", false},
		{"pr://title", false},
		{"pr://body", false},
		{"\xff", false},
		{strings.Repeat("a", 512), true},
		{strings.Repeat("a", 513), false},
	}

	for _, tc := range tests {
		err := suppress.ValidPath(tc.path)
		if (err == nil) != tc.ok {
			t.Errorf("ValidPath(%q) = %v, want ok %v", tc.path, err, tc.ok)
		}

		if err != nil && !errors.Is(err, suppress.ErrPath) {
			t.Errorf("ValidPath(%q) = %v, want ErrPath", tc.path, err)
		}
	}
}

func TestValidReason(t *testing.T) {
	t.Parallel()

	tests := []struct {
		reason string
		ok     bool
	}{
		{"kept on purpose", true},
		{"  padded  ", true},
		{strings.Repeat("é", 200), true},
		{strings.Repeat("é", 201), false},
		{"", false},
		{"   ", false},
		{"two\nlines", false},
		{"tab\there", false},
		{"bell\a", false},
		{"\xff", false},
	}

	for _, tc := range tests {
		err := suppress.ValidReason(tc.reason)
		if (err == nil) != tc.ok {
			t.Errorf("ValidReason(%q) = %v, want ok %v", tc.reason, err, tc.ok)
		}
	}
}

func TestValidate(t *testing.T) {
	t.Parallel()

	good := suppress.Entry{Rule: "AGT-001", Path: "docs/", Reason: "examples"}
	many := make([]suppress.Entry, suppress.MaxEntries+1)

	for i := range many {
		many[i] = good
	}

	tests := []struct {
		name    string
		entries []suppress.Entry
		want    error
	}{
		{"none", nil, nil},
		{"one", []suppress.Entry{good}, nil},
		{"at cap", many[:suppress.MaxEntries], nil},
		{"over cap", many, suppress.ErrEntries},
		{"rule", []suppress.Entry{{Rule: "model/x", Path: "a", Reason: "r"}}, suppress.ErrRule},
		{"path", []suppress.Entry{{Rule: "AGT-001", Path: "/", Reason: "r"}}, suppress.ErrPath},
		{"reason", []suppress.Entry{{Rule: "AGT-001", Path: "a", Reason: ""}}, suppress.ErrReason},
		{"untrimmed reason", []suppress.Entry{{Rule: "AGT-001", Path: "a", Reason: " r"}}, suppress.ErrReason},
	}

	for _, tc := range tests {
		if got := suppress.Validate(tc.entries); !errors.Is(got, tc.want) {
			t.Errorf("%s: Validate = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestParseInline(t *testing.T) {
	t.Parallel()

	type result struct {
		Rule, Reason string
		OK           bool
	}

	tests := []struct {
		line string
		want result
	}{
		{"# cerberus-ignore AGT-001: kept on purpose", result{"AGT-001", "kept on purpose", true}},
		{"<!-- cerberus-ignore AGT-006: example -->", result{"AGT-006", "example", true}},
		{"/* cerberus-ignore zizmor/unpinned-uses: vendored */", result{"zizmor/unpinned-uses", "vendored", true}},
		{"x // cerberus-ignore\tgitleaks/not-scanned:  fixture  ", result{"gitleaks/not-scanned", "fixture", true}},
		{"cerberus-ignore   AGT-001:r", result{"AGT-001", "r", true}},
		{"cerberus-ignore AGT-001: a: b", result{"AGT-001", "a: b", true}},
		{"cerberus-ignoreAGT-001: r", result{}},
		{"cerberus-ignore AGT-001 : r", result{}},
		{"cerberus-ignore AGT-001:", result{}},
		{"cerberus-ignore AGT-001: -->", result{}},
		{"cerberus-ignore AGT-001 reason", result{}},
		{"cerberus-ignore AGT-*: r", result{}},
		{"cerberus-ignore model/secret: r", result{}},
		{"cerberus-ignore: r", result{}},
		{"no marker here", result{}},
		{"cerberus-ignore AGT-001: " + strings.Repeat("x", 201), result{}},
		{"cerberus-ignore AGT-001: bell\a", result{}},
		{"CERBERUS-IGNORE AGT-001: r", result{}},
	}

	for _, tc := range tests {
		rule, reason, ok := suppress.ParseInline(tc.line)
		if diff := cmp.Diff(tc.want, result{rule, reason, ok}); diff != "" {
			t.Errorf("ParseInline(%q) (-want +got):\n%s", tc.line, diff)
		}
	}
}

// fixture is a file whose line 1 is a suppression comment for AGT-001 and
// line 2 the line a finding is on.
const (
	comment = "<!-- cerberus-ignore AGT-001: example of a poisoned line -->"
	reason  = "example of a poisoned line"

	runComment = "# cerberus-ignore zizmor/template-injection: the value is a fixed matrix entry"
	runOld     = "- run: echo \"${{ matrix.target }}\""
	runNew     = "- run: echo \"${{ github.event.pull_request.title }}\""
	keyComment = "# cerberus-ignore gitleaks/generic-api-key: test fixture key"
)

func modified(lines ...changeset.Line) changeset.File {
	return changeset.File{
		OldPath: u("a.md"), NewPath: u("a.md"), Status: changeset.StatusModified,
		Hunks: []changeset.Hunk{{Lines: lines}},
	}
}

func ctx(text string) changeset.Line {
	return changeset.Line{Kind: changeset.KindContext, Old: 1, New: 1, Text: u(text)}
}

func ctxAt(old, n int, text string) changeset.Line {
	return changeset.Line{Kind: changeset.KindContext, Old: old, New: n, Text: u(text)}
}

func deleted(old int, text string) changeset.Line {
	return changeset.Line{Kind: changeset.KindDeleted, Old: old, Text: u(text)}
}

func added(n int, text string) changeset.Line {
	return changeset.Line{Kind: changeset.KindAdded, New: n, Text: u(text)}
}

func finding(rule, path string, line int, sev review.Severity) review.Finding {
	return review.Finding{RuleID: rule, Severity: sev, Path: u(path), Line: line, Message: "m"}
}

type outcome struct {
	Kept       []string
	Suppressed []string
}

func summarize(kept []review.Finding, sup []suppress.Suppressed) outcome {
	var o outcome

	for _, f := range kept {
		o.Kept = append(o.Kept, f.RuleID+"@"+f.Path.Raw())
	}

	for _, s := range sup {
		o.Suppressed = append(o.Suppressed, s.Finding.RuleID+"@"+s.Finding.Path.Raw()+" "+string(s.Source)+": "+s.Reason.Raw())
	}

	return o
}

func TestApplyInline(t *testing.T) {
	t.Parallel()

	head := comment + "\nbad line\n"
	base := comment + "\n"
	suppressed := outcome{Suppressed: []string{"AGT-001@a.md inline: " + reason}}
	kept := outcome{Kept: []string{"AGT-001@a.md"}}

	tests := []struct {
		name    string
		finding review.Finding
		diff    changeset.Diff
		base    mapTree
		head    mapTree
		held    []review.Untrusted
		want    outcome
	}{
		{
			name:    "old comment, the pull request adds the line below it",
			finding: finding("AGT-001", "a.md", 2, review.SeverityHigh),
			diff:    changeset.Diff{Files: []changeset.File{modified(ctx(comment), added(2, "bad line"))}},
			base:    mapTree{"a.md": base}, head: mapTree{"a.md": head},
			want: kept,
		},
		{
			name:    "comment and line both unchanged in base",
			finding: finding("AGT-001", "a.md", 2, review.SeverityHigh),
			diff:    changeset.Diff{Files: []changeset.File{modified(ctxAt(1, 1, comment), ctxAt(2, 2, "bad line"), added(3, "x"))}},
			base:    mapTree{"a.md": head}, head: mapTree{"a.md": head + "x\n"},
			want: suppressed,
		},
		{
			name:    "rewritten run line under an old comment",
			finding: finding("zizmor/template-injection", "w.yml", 2, review.SeverityHigh),
			diff: changeset.Diff{Files: []changeset.File{{
				OldPath: u("w.yml"), NewPath: u("w.yml"), Status: changeset.StatusModified,
				Hunks: []changeset.Hunk{{Lines: []changeset.Line{
					ctxAt(1, 1, runComment), deleted(2, runOld), added(2, runNew),
				}}},
			}}},
			base: mapTree{"w.yml": runComment + "\n" + runOld + "\n"},
			head: mapTree{"w.yml": runComment + "\n" + runNew + "\n"},
			want: outcome{Kept: []string{"zizmor/template-injection@w.yml"}},
		},
		{
			name:    "replaced fixture key under an old gitleaks comment",
			finding: finding("gitleaks/generic-api-key", "k.env", 2, review.SeverityHigh),
			diff: changeset.Diff{Files: []changeset.File{{
				OldPath: u("k.env"), NewPath: u("k.env"), Status: changeset.StatusModified,
				Hunks: []changeset.Hunk{{Lines: []changeset.Line{
					ctxAt(1, 1, keyComment), deleted(2, "API_KEY=fixture-0000"), added(2, "API_KEY=real-1111"),
				}}},
			}}},
			base: mapTree{"k.env": keyComment + "\nAPI_KEY=fixture-0000\n"},
			head: mapTree{"k.env": keyComment + "\nAPI_KEY=real-1111\n"},
			want: outcome{Kept: []string{"gitleaks/generic-api-key@k.env"}},
		},
		{
			name:    "rewritten line, diff not given",
			finding: finding("AGT-001", "a.md", 2, review.SeverityHigh),
			base:    mapTree{"a.md": comment + "\nold line\n"}, head: mapTree{"a.md": head},
			want: kept,
		},
		{
			name:    "moved pair: both lines in base at other line numbers",
			finding: finding("AGT-001", "a.md", 2, review.SeverityHigh),
			diff: changeset.Diff{Files: []changeset.File{modified(
				deleted(1, "x"), deleted(2, "y"), ctxAt(3, 1, comment), ctxAt(4, 2, "bad line"),
			)}},
			base: mapTree{"a.md": "x\ny\n" + head}, head: mapTree{"a.md": head},
			want: suppressed,
		},
		{
			name:    "both lines in base but not adjacent",
			finding: finding("AGT-001", "a.md", 2, review.SeverityHigh),
			diff: changeset.Diff{Files: []changeset.File{modified(
				ctxAt(1, 1, comment), deleted(2, "other"), ctxAt(3, 2, "bad line"),
			)}},
			base: mapTree{"a.md": comment + "\nother\nbad line\n"}, head: mapTree{"a.md": head},
			want: kept,
		},
		{
			name:    "line in base above the comment, not below",
			finding: finding("AGT-001", "a.md", 2, review.SeverityHigh),
			base:    mapTree{"a.md": "bad line\n" + comment + "\n"}, head: mapTree{"a.md": head},
			want: kept,
		},
		{
			name:    "empty finding line, base ends after the comment",
			finding: finding("AGT-001", "a.md", 2, review.SeverityHigh),
			base:    mapTree{"a.md": comment + "\n"}, head: mapTree{"a.md": comment + "\n\nx\n"},
			want: kept,
		},
		{
			name:    "empty finding line, base holds it",
			finding: finding("AGT-001", "a.md", 2, review.SeverityHigh),
			base:    mapTree{"a.md": comment + "\n\nx\n"}, head: mapTree{"a.md": comment + "\n\nx\n"},
			want: suppressed,
		},
		{
			name:    "same-line comment on a line the pull request added",
			finding: finding("AGT-001", "a.md", 1, review.SeverityMedium),
			diff:    changeset.Diff{Files: []changeset.File{modified(added(1, comment), ctxAt(1, 2, "bad line"))}},
			base:    mapTree{"a.md": head}, head: mapTree{"a.md": head},
			want: kept,
		},
		{
			name:    "comment line added, finding line unchanged",
			finding: finding("AGT-001", "a.md", 2, review.SeverityHigh),
			diff:    changeset.Diff{Files: []changeset.File{modified(added(1, comment), ctxAt(1, 2, "bad line"))}},
			base:    mapTree{"a.md": head}, head: mapTree{"a.md": head},
			want: kept,
		},
		{
			name:    "same-line comment, base lacks the line",
			finding: finding("AGT-001", "a.md", 1, review.SeverityMedium),
			base:    mapTree{"a.md": "x\n"}, head: mapTree{"a.md": head},
			want: kept,
		},
		{
			name:    "same-line comment for another rule, line-above comment for this one",
			finding: finding("AGT-001", "a.md", 2, review.SeverityHigh),
			base:    mapTree{"a.md": comment + "\n# cerberus-ignore AGT-002: other\n"},
			head:    mapTree{"a.md": comment + "\n# cerberus-ignore AGT-002: other\n"},
			want:    suppressed,
		},
		{
			name:    "comment on the finding's own line",
			finding: finding("AGT-001", "a.md", 1, review.SeverityMedium),
			diff:    changeset.Diff{Files: []changeset.File{modified(ctx(comment), added(2, "bad line"))}},
			base:    mapTree{"a.md": base}, head: mapTree{"a.md": head},
			want: suppressed,
		},
		{
			name:    "file outside the diff",
			finding: finding("AGT-001", "a.md", 2, review.SeverityLow),
			base:    mapTree{"a.md": head}, head: mapTree{"a.md": head},
			want: suppressed,
		},
		{
			name:    "carriage return in head only",
			finding: finding("AGT-001", "a.md", 2, review.SeverityHigh),
			base:    mapTree{"a.md": head}, head: mapTree{"a.md": comment + "\r\nbad line\r\n"},
			want: suppressed,
		},
		{
			name:    "comment line added by the pull request",
			finding: finding("AGT-001", "a.md", 2, review.SeverityHigh),
			diff:    changeset.Diff{Files: []changeset.File{modified(added(1, comment), added(2, "bad line"))}},
			base:    mapTree{"a.md": base}, head: mapTree{"a.md": head},
			want: kept,
		},
		{
			name:    "base lacks the line",
			finding: finding("AGT-001", "a.md", 2, review.SeverityHigh),
			base:    mapTree{"a.md": "other\n"}, head: mapTree{"a.md": head},
			want: kept,
		},
		{
			name:    "base lacks the file",
			finding: finding("AGT-001", "a.md", 2, review.SeverityHigh),
			base:    mapTree{}, head: mapTree{"a.md": head},
			want: kept,
		},
		{
			name:    "renamed: base has the line at the old path only",
			finding: finding("AGT-001", "b.md", 2, review.SeverityHigh),
			diff: changeset.Diff{Files: []changeset.File{{
				OldPath: u("a.md"), NewPath: u("b.md"), Status: changeset.StatusRenamed,
				Hunks: []changeset.Hunk{{Lines: []changeset.Line{ctx(comment), added(2, "bad line")}}},
			}}},
			base: mapTree{"a.md": base}, head: mapTree{"b.md": head},
			want: outcome{Kept: []string{"AGT-001@b.md"}},
		},
		{
			name:    "wrong rule",
			finding: finding("AGT-002", "a.md", 2, review.SeverityHigh),
			base:    mapTree{"a.md": head}, head: mapTree{"a.md": head},
			want: outcome{Kept: []string{"AGT-002@a.md"}},
		},
		{
			name:    "critical",
			finding: finding("AGT-001", "a.md", 2, review.SeverityCritical),
			base:    mapTree{"a.md": head}, head: mapTree{"a.md": head},
			want: kept,
		},
		{
			name:    "unknown severity ranks as critical",
			finding: finding("AGT-001", "a.md", 2, 0),
			base:    mapTree{"a.md": head}, head: mapTree{"a.md": head},
			want: kept,
		},
		{
			name:    "pr:// path",
			finding: finding("AGT-001", "pr://body", 2, review.SeverityHigh),
			base:    mapTree{"pr://body": head}, head: mapTree{"pr://body": head},
			want: outcome{Kept: []string{"AGT-001@pr://body"}},
		},
		{
			name:    "no line",
			finding: finding("AGT-001", "a.md", 0, review.SeverityHigh),
			base:    mapTree{"a.md": head}, head: mapTree{"a.md": head},
			want: kept,
		},
		{
			name:    "comment two lines above",
			finding: finding("AGT-001", "a.md", 3, review.SeverityHigh),
			base:    mapTree{"a.md": comment + "\nx\n"}, head: mapTree{"a.md": comment + "\nx\nbad line\n"},
			want: kept,
		},
		{
			name:    "withheld path",
			finding: finding("AGT-001", "a.md", 2, review.SeverityHigh),
			base:    mapTree{"a.md": head}, head: mapTree{"a.md": head},
			held: []review.Untrusted{u("a.md")},
			want: kept,
		},
		{
			name:    "binary file",
			finding: finding("AGT-001", "a.md", 2, review.SeverityHigh),
			diff: changeset.Diff{Files: []changeset.File{{
				OldPath: u("a.md"), NewPath: u("a.md"), Status: changeset.StatusModified, Binary: true,
			}}},
			base: mapTree{"a.md": head}, head: mapTree{"a.md": head},
			want: kept,
		},
		{
			name:    "model finding",
			finding: finding("model/secret", "a.md", 2, review.SeverityHigh),
			base:    mapTree{"a.md": "# cerberus-ignore model/secret: x\n"},
			head:    mapTree{"a.md": "# cerberus-ignore model/secret: x\nbad\n"},
			want:    outcome{Kept: []string{"model/secret@a.md"}},
		},
		{
			name:    "comment deeper in the file",
			finding: finding("AGT-001", "a.md", 3, review.SeverityHigh),
			base:    mapTree{"a.md": "x\n" + comment + "\nbad line\n"}, head: mapTree{"a.md": "x\n" + comment + "\nbad line\n"},
			want: suppressed,
		},
		{
			name:    "last line without a newline",
			finding: finding("AGT-001", "a.md", 2, review.SeverityHigh),
			base:    mapTree{"a.md": "x\n" + comment}, head: mapTree{"a.md": "x\n" + comment},
			want: suppressed,
		},
		{
			name:    "line past the end of the file",
			finding: finding("AGT-001", "a.md", 9, review.SeverityHigh),
			base:    mapTree{"a.md": head}, head: mapTree{"a.md": head},
			want: kept,
		},
	}

	for _, tc := range tests {
		in := suppress.Input{Diff: tc.diff, Base: tc.base, Head: tc.head, Withheld: tc.held}

		k, s := suppress.Apply([]review.Finding{tc.finding}, nil, in)
		if diff := cmp.Diff(tc.want, summarize(k, s)); diff != "" {
			t.Errorf("%s (-want +got):\n%s", tc.name, diff)
		}
	}
}

func TestApplyNilTrees(t *testing.T) {
	t.Parallel()

	k, s := suppress.Apply([]review.Finding{finding("AGT-001", "a.md", 2, review.SeverityHigh)}, nil, suppress.Input{})
	if diff := cmp.Diff(outcome{Kept: []string{"AGT-001@a.md"}}, summarize(k, s)); diff != "" {
		t.Errorf("(-want +got):\n%s", diff)
	}
}

func TestApplyConfig(t *testing.T) {
	t.Parallel()

	entries := []suppress.Entry{
		{Rule: "AGT-001", Path: "docs/examples/", Reason: "examples"},
		{Rule: "AGT-002", Path: "AGENTS.md", Reason: "exact"},
		{Rule: "gitleaks/not-scanned", Path: "fixtures", Reason: "no slash"},
	}

	findings := []review.Finding{
		finding("AGT-001", "docs/examples/a.md", 3, review.SeverityCritical),
		finding("AGT-001", "docs/examples/deep/b.md", 0, review.SeverityHigh),
		finding("AGT-001", "docs/examples.md", 1, review.SeverityHigh),
		finding("AGT-002", "AGENTS.md", 1, review.SeverityHigh),
		finding("AGT-002", "AGENTS.md.bak", 1, review.SeverityHigh),
		finding("AGT-002", "sub/AGENTS.md", 1, review.SeverityHigh),
		finding("AGT-003", "docs/examples/a.md", 1, review.SeverityHigh),
		finding("gitleaks/not-scanned", "fixtures/x", 1, review.SeverityHigh),
		finding("gitleaks/not-scanned", "fixtures", 1, review.SeverityHigh),
		finding("AGT-001", "", 1, review.SeverityHigh),
		finding("model/secret", "docs/examples/a.md", 1, review.SeverityHigh),
	}

	findings = append(findings, finding("AGT-001", "docs/examples/held.zip", 0, review.SeverityHigh))
	held := suppress.Input{Withheld: []review.Untrusted{u("docs/examples/held.zip")}}

	k, s := suppress.Apply(findings, append(entries, suppress.Entry{Rule: "AGT-001", Path: "pr:/", Reason: "x"}), held)

	want := outcome{
		Kept: []string{
			"AGT-001@docs/examples.md", "AGT-002@AGENTS.md.bak", "AGT-002@sub/AGENTS.md",
			"AGT-003@docs/examples/a.md", "gitleaks/not-scanned@fixtures/x", "AGT-001@", "model/secret@docs/examples/a.md",
			"AGT-001@docs/examples/held.zip",
		},
		Suppressed: []string{
			"AGT-001@docs/examples/a.md config: examples",
			"AGT-001@docs/examples/deep/b.md config: examples",
			"AGT-002@AGENTS.md config: exact",
			"gitleaks/not-scanned@fixtures config: no slash",
		},
	}

	if diff := cmp.Diff(want, summarize(k, s)); diff != "" {
		t.Errorf("(-want +got):\n%s", diff)
	}
}

func FuzzParseInline(f *testing.F) {
	for _, seed := range []string{
		"# cerberus-ignore AGT-001: kept on purpose",
		"<!-- cerberus-ignore zizmor/x: r -->",
		"cerberus-ignore",
		"cerberus-ignore :",
		"cerberus-ignore AGT-001:\xff",
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, line string) {
		rule, reason, ok := suppress.ParseInline(line)
		if !ok {
			if rule != "" || reason != "" {
				t.Fatalf("not ok but returned %q, %q", rule, reason)
			}

			return
		}

		checkParsed(t, line, rule, reason)
	})
}

// checkParsed holds what ParseInline promises for a line it accepts.
func checkParsed(t *testing.T, line, rule, reason string) {
	t.Helper()

	if err := suppress.ValidRule(rule); err != nil {
		t.Fatalf("rule %q: %v", rule, err)
	}

	if !strings.Contains(line, "cerberus-ignore") || !strings.Contains(line, rule) {
		t.Fatalf("parsed %q from a line without it", rule)
	}

	// A reason passes Validate as config stores it: trimmed, one line.
	if err := suppress.Validate([]suppress.Entry{{Rule: rule, Path: "a", Reason: reason}}); err != nil {
		t.Fatalf("reason %q: %v", reason, err)
	}
}
