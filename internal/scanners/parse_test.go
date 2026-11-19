package scanners

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/MarselOtska/cerberus/internal/render"
	"github.com/MarselOtska/cerberus/internal/review"
	"github.com/MarselOtska/cerberus/internal/scanners/sarif"
)

func fixture(tb testing.TB, name string) []byte {
	tb.Helper()

	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		tb.Fatal(err)
	}

	return data
}

type summary struct {
	Rule     string
	Severity review.Severity
	Path     string
	Line     int
}

func summarize(t *testing.T, results []sarif.Result, file string, lines int) []summary {
	t.Helper()

	files := map[string]source{file: newSource(strings.Repeat("\n", lines-1))}
	out := make([]summary, 0, len(results))

	for _, r := range results {
		o, err := normalize(r, files)
		if err != nil {
			t.Fatalf("normalize(%s) error = %v", r.RuleID, err)
		}

		out = append(out, summary{o.finding.RuleID, o.finding.Severity, o.finding.Path.Raw(), o.finding.Line})
	}

	return out
}

// The fixtures are real output of zizmor 1.29.0 and actionlint 1.7.12.
func TestParseZizmorRealOutput(t *testing.T) {
	t.Parallel()

	got, err := parseZizmor(fixture(t, "zizmor.sarif"))
	if err != nil {
		t.Fatalf("parseZizmor() error = %v", err)
	}

	const path = ".github/workflows/ci.yml"

	want := []summary{
		{"zizmor/artipacked", review.SeverityMedium, path, 9},
		{"zizmor/dangerous-triggers", review.SeverityHigh, path, 2},
		{"zizmor/template-injection", review.SeverityHigh, path, 10},
		{"zizmor/unpinned-uses", review.SeverityHigh, path, 9},
		{"zizmor/anonymous-definition", review.SeverityLow, path, 6},
		{"zizmor/concurrency-limits", review.SeverityLow, path, 2},
	}
	if diff := cmp.Diff(want, summarize(t, got, path, 12)); diff != "" {
		t.Errorf("findings (-want +got):\n%s", diff)
	}
}

func TestParseActionlintRealOutput(t *testing.T) {
	t.Parallel()

	got, err := parseActionlint(fixture(t, "actionlint.json"))
	if err != nil {
		t.Fatalf("parseActionlint() error = %v", err)
	}

	const path = ".github/workflows/bad.yml"

	want := []summary{
		{"actionlint/expression", review.SeverityMedium, path, 9},
		{"actionlint/expression", review.SeverityMedium, path, 10},
	}
	if diff := cmp.Diff(want, summarize(t, got, path, 12)); diff != "" {
		t.Errorf("findings (-want +got):\n%s", diff)
	}
}

func zizmorSARIF(rule, severity, uri, line string) string {
	return `{"version":"2.1.0","runs":[{"results":[{"ruleId":"` + rule + `","level":"error",
	"properties":{"zizmor/severity":"` + severity + `"},
	"locations":[{"physicalLocation":{"artifactLocation":{"uri":"` + uri + `"},"region":{"startLine":` + line + `}}}]}]}]}`
}

func TestZizmorSeverity(t *testing.T) {
	t.Parallel()

	tests := []struct {
		severity string
		want     review.Severity
	}{
		{"High", review.SeverityHigh},
		{"Medium", review.SeverityMedium},
		{"Low", review.SeverityLow},
		{"Informational", review.SeverityLow},
		{"Unknown", review.SeverityLow},
	}

	for _, tc := range tests {
		t.Run(tc.severity, func(t *testing.T) {
			t.Parallel()

			got, err := parseZizmor([]byte(zizmorSARIF("zizmor/a-b", tc.severity, "./x.yml", "2")))
			if err != nil {
				t.Fatalf("parseZizmor() error = %v", err)
			}

			want := []summary{{"zizmor/a-b", tc.want, "x.yml", 2}}
			if diff := cmp.Diff(want, summarize(t, got, "x.yml", 3)); diff != "" {
				t.Errorf("finding (-want +got):\n%s", diff)
			}
		})
	}
}

func TestParseRejectsMalformed(t *testing.T) {
	t.Parallel()

	zizmor := []struct{ name, data string }{
		{"empty", ""},
		{"null", "null"},
		{"array", "[]"},
		{"object", "{}"},
		{"other SARIF version", `{"version":"2.0.0","runs":[{"results":[]}]}`},
		{"no results", `{"version":"2.1.0","runs":[{}]}`},
		{"rule of another tool", zizmorSARIF("actionlint/a", "High", "x.yml", "1")},
		{"rule without a tool", zizmorSARIF("a", "High", "x.yml", "1")},
		{"upper case rule", zizmorSARIF("zizmor/Abc", "High", "x.yml", "1")},
		{"escape in rule", zizmorSARIF(`zizmor/a\u001b[2J`, "High", "x.yml", "1")},
		{"long rule", zizmorSARIF("zizmor/"+strings.Repeat("a", maxIdentLen+1), "High", "x.yml", "1")},
		{"no severity", `{"version":"2.1.0","runs":[{"results":[{"ruleId":"zizmor/a",
			"locations":[{"physicalLocation":{"artifactLocation":{"uri":"x.yml"},"region":{"startLine":1}}}]}]}]}`},
		{"line zero", zizmorSARIF("zizmor/a", "High", "x.yml", "0")},
	}

	for _, tc := range zizmor {
		t.Run("zizmor "+tc.name, func(t *testing.T) {
			t.Parallel()

			if _, err := parseZizmor([]byte(tc.data)); !errors.Is(err, ErrMalformedOutput) {
				t.Fatalf("parseZizmor() error = %v, want %v", err, ErrMalformedOutput)
			}
		})
	}

	actionlint := []struct{ name, data string }{
		{"empty", ""},
		{"null", "null"},
		{"object", "{}"},
		{"trailing data", "[] x"},
		{"null element", "[null]"},
		{"negative line", `[{"filepath":"x.yml","line":-1,"kind":"expression"}]`},
		{"huge line", `[{"filepath":"x.yml","line":2147483648,"kind":"expression"}]`},
		{"invalid kind", `[{"filepath":"x.yml","line":1,"kind":"Bad Kind"}]`},
		{"no kind", `[{"filepath":"x.yml","line":1}]`},
	}

	for _, tc := range actionlint {
		t.Run("actionlint "+tc.name, func(t *testing.T) {
			t.Parallel()

			if _, err := parseActionlint([]byte(tc.data)); !errors.Is(err, ErrMalformedOutput) {
				t.Fatalf("parseActionlint() error = %v, want %v", err, ErrMalformedOutput)
			}
		})
	}
}

// A parse error must not carry scanner output, which quotes the pull request.
func TestParseErrorsAreFixedText(t *testing.T) {
	t.Parallel()

	const secret = "attacker-controlled-text"

	for _, data := range []string{secret, zizmorSARIF(secret, "High", "x.yml", "1"), `["` + secret + `"]`} {
		for _, parse := range []func([]byte) ([]sarif.Result, error){parseZizmor, parseActionlint} {
			_, err := parse([]byte(data))
			if err != nil && strings.Contains(err.Error(), secret) {
				t.Errorf("error quotes the input: %v", err)
			}
		}
	}
}

const normalizedFile = ".github/workflows/ci.yml"

func normalizedLines() map[string]source {
	return map[string]source{normalizedFile: newSource("  first line  \nsecond\r\n")}
}

func zizmorResult(uri string, line int) sarif.Result {
	return sarif.Result{
		RuleID: "zizmor/a", Level: "error",
		Properties: map[string]string{propSeverity: "High"}, URI: uri, StartLine: line,
	}
}

func TestNormalize(t *testing.T) {
	t.Parallel()

	const file = normalizedFile

	syntax := func(line int) sarif.Result {
		return sarif.Result{RuleID: ruleSyntax, Level: "warning", Properties: nil, URI: file, StartLine: line}
	}

	tests := []struct {
		name     string
		result   sarif.Result
		line     int
		evidence string
	}{
		{"evidence is the trimmed file line", zizmorResult("./"+file, 1), 1, "first line"},
		{"carriage return is not evidence", zizmorResult(file, 2), 2, "second"},
		{"empty last line", zizmorResult(file, 3), 3, ""},
		{"syntax error at line zero", syntax(0), 1, "first line"},
		{"syntax error past the end", syntax(40), 3, ""},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := normalize(tc.result, normalizedLines())
			if err != nil {
				t.Fatalf("normalize() error = %v", err)
			}

			if got.finding.Line != tc.line || got.finding.Evidence.Raw() != tc.evidence {
				t.Errorf("line %d evidence %q, want line %d evidence %q",
					got.finding.Line, got.finding.Evidence.Raw(), tc.line, tc.evidence)
			}

			if got.finding.Path.Raw() != file || got.file != file {
				t.Errorf("path %q, file %q, want %q", got.finding.Path.Raw(), got.file, file)
			}
		})
	}
}

func TestNormalizeRejects(t *testing.T) {
	t.Parallel()

	const file = normalizedFile

	tests := []struct {
		name   string
		result sarif.Result
	}{
		{"file outside the scan", zizmorResult("other.yml", 1)},
		{"escaping path", zizmorResult("../"+file, 1)},
		{"absolute path", zizmorResult("/"+file, 1)},
		{"empty path", zizmorResult("", 1)},
		{"line past the end", zizmorResult(file, 4)},
		{"line zero", zizmorResult(file, 0)},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if _, err := normalize(tc.result, normalizedLines()); !errors.Is(err, ErrMalformedOutput) {
				t.Fatalf("normalize() error = %v, want %v", err, ErrMalformedOutput)
			}
		})
	}
}

func TestNotAuditedSeverity(t *testing.T) {
	t.Parallel()

	tests := []struct {
		file string
		want review.Severity
	}{
		{".github/workflows/ci.yml", review.SeverityHigh},
		{".GitHub/Workflows/ci.yml", review.SeverityHigh},
		{"testdata/action.yml", review.SeverityMedium},
		{"action.yml", review.SeverityMedium},
	}

	for _, tc := range tests {
		t.Run(tc.file, func(t *testing.T) {
			t.Parallel()

			got, err := normalize(notAudited(tc.file), map[string]source{tc.file: newSource("broken: [")})
			if err != nil {
				t.Fatalf("normalize() error = %v", err)
			}

			if got.finding.Severity != tc.want {
				t.Errorf("severity = %v, want %v", got.finding.Severity, tc.want)
			}

			if got.finding.Message != messageNotAudited {
				t.Errorf("message = %q", got.finding.Message)
			}

			if want := newSource("broken: [").sum; got.text != want {
				t.Errorf("key text = %q, want the content hash %q", got.text, want)
			}
		})
	}
}

// The two scanners number lines differently: zizmor counts LF only, actionlint
// also counts CR, NEL, LS and PS, as YAML 1.1 does. Both were run on such files.
func TestNormalizeCountsLinesLikeTheScanner(t *testing.T) {
	t.Parallel()

	const (
		file       = ".github/workflows/a.yml"
		actionlint = "actionlint/expression"
		zizmor     = "zizmor/template-injection"
	)

	tests := []struct {
		name    string
		content string
		rule    string
		line    int
	}{
		{name: "actionlint counts a lone CR", content: "# one\r# two\rrun: bad\r", rule: actionlint, line: 3},
		{name: "actionlint counts CRLF once", content: "# one\r\n# two\r\nrun: bad\r\n", rule: actionlint, line: 3},
		{name: "actionlint counts NEL", content: "# one\u0085run: bad\n", rule: actionlint, line: 2},
		{name: "actionlint counts LS", content: "# one\u2028run: bad\n", rule: actionlint, line: 2},
		{name: "actionlint counts PS", content: "# one\u2029run: bad\n", rule: actionlint, line: 2},
		{name: "actionlint counts LF", content: "# one\nrun: bad\n", rule: actionlint, line: 2},
		{name: "zizmor does not count a lone CR", content: "# one\r# two\nrun: bad\n", rule: zizmor, line: 2},
		{name: "zizmor does not count NEL", content: "# one\u0085# two\nrun: bad\n", rule: zizmor, line: 2},
		{name: "zizmor counts CRLF once", content: "# one\r\nrun: bad\r\n", rule: zizmor, line: 2},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			r := sarif.Result{RuleID: tc.rule, Level: "warning", URI: file, StartLine: tc.line, Annotation: ""}

			got, err := normalize(r, map[string]source{file: newSource(tc.content)})
			if err != nil {
				t.Fatalf("normalize() error = %v", err)
			}

			if evidence := got.finding.Evidence.Raw(); evidence != "run: bad" {
				t.Errorf("evidence = %q, want the flagged line", evidence)
			}
		})
	}
}

// The annotations are the ones zizmor 1.29.0 writes. Only a name on the fixed list
// identifies a dangerous trigger, and nothing of the annotation is kept.
func TestKeyOfADangerousTrigger(t *testing.T) {
	t.Parallel()

	const (
		file    = ".github/workflows/a.yml"
		content = "name: x\non:\n  workflow_run:\n    workflows: [a]\njobs: {}\n"
		suffix  = " is almost always used insecurely"
	)

	type key struct {
		Text      string
		Unmatched bool
	}

	tests := []struct {
		name       string
		rule       string
		annotation string
		want       key
	}{
		{"pull_request_target", ruleDangerousTriggers, "pull_request_target" + suffix, key{"pull_request_target", false}},
		{"workflow_run", ruleDangerousTriggers, "workflow_run" + suffix, key{"workflow_run", false}},
		{"a trigger not on the list", ruleDangerousTriggers, "push" + suffix, key{"", true}},
		{"a listed name inside other text", ruleDangerousTriggers, "see workflow_run" + suffix, key{"", true}},
		{"a name alone", ruleDangerousTriggers, "workflow_run", key{"", true}},
		{"no annotation", ruleDangerousTriggers, "", key{"", true}},
		{"another rule keeps its line", "zizmor/concurrency-limits", "workflow_run" + suffix, key{"on:", false}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			r := sarif.Result{RuleID: tc.rule, Level: "warning", URI: file, StartLine: 2, Annotation: tc.annotation}

			got, err := normalize(r, map[string]source{file: newSource(content)})
			if err != nil {
				t.Fatalf("normalize() error = %v", err)
			}

			if diff := cmp.Diff(tc.want, key{got.text, got.unmatched}); diff != "" {
				t.Errorf("key (-want +got):\n%s", diff)
			}
		})
	}
}

func TestMessage(t *testing.T) {
	t.Parallel()

	tests := []struct{ id, want string }{
		{"zizmor/template-injection", "zizmor audit template-injection, see https://docs.zizmor.sh/audits/#template-injection"},
		{"zizmor/not-audited", messageNotAudited},
		{"actionlint/expression", "actionlint expression check"},
		{"zizmor/Bad", ""},
		{"AGT-001", ""},
	}

	for _, tc := range tests {
		if got := Message(tc.id); got != tc.want {
			t.Errorf("Message(%q) = %q, want %q", tc.id, got, tc.want)
		}
	}
}

func TestValidRuleID(t *testing.T) {
	t.Parallel()

	tests := []struct {
		id   string
		want bool
	}{
		{"zizmor/template-injection", true},
		{"zizmor/not-audited", true},
		{"actionlint/expression", true},
		{"zizmor/", false},
		{"AGT-001", false},
		{"zizmor/Bad", false},
		{"other/expression", false},
		{"zizmor/a\x1b[2J", false},
	}

	for _, tc := range tests {
		if got := ValidRuleID(tc.id); got != tc.want {
			t.Errorf("ValidRuleID(%q) = %v, want %v", tc.id, got, tc.want)
		}
	}
}

func TestParseVersion(t *testing.T) {
	t.Parallel()

	tests := []struct {
		out  string
		want string
		ok   bool
	}{
		{"zizmor 1.29.0\n", "1.29.0", true},
		{"1.7.12\ninstalled by downloading\n", "1.7.12", true},
		{"v1.7.12\nbuilt from source\n", "1.7.12", true},
		{"v\n", "", false},
		{"scanner \x1b[31mred\n", "", false},
		{"", "", false},
	}

	for _, tc := range tests {
		got, ok := parseVersion([]byte(tc.out))
		if got != tc.want || ok != tc.ok {
			t.Errorf("parseVersion(%q) = %q, %v, want %q, %v", tc.out, got, ok, tc.want, tc.ok)
		}
	}
}

// normalizeAll keeps what normalize accepts; it must refuse the rest cleanly.
func normalizeAll(t *testing.T, results []sarif.Result) []review.Finding {
	t.Helper()

	findings := make([]review.Finding, 0, len(results))

	for _, r := range results {
		file, ok := cleanPath(r.URI)
		if !ok {
			continue
		}

		o, err := normalize(r, map[string]source{file: newSource("\x1b[2Jline one\nline two")})
		if err == nil {
			findings = append(findings, o.finding)
		} else if !errors.Is(err, ErrMalformedOutput) {
			t.Fatalf("unexpected error: %v", err)
		}
	}

	return findings
}

func checkFinding(t *testing.T, f review.Finding) {
	t.Helper()

	if !ValidRuleID(f.RuleID) || Message(f.RuleID) == "" {
		t.Errorf("rule ID %q is not valid", f.RuleID)
	}

	if f.Severity < review.SeverityLow || f.Severity > review.SeverityCritical {
		t.Errorf("severity %d is not valid", f.Severity)
	}

	if f.Line < 1 {
		t.Errorf("line %d is not valid", f.Line)
	}

	if !filepath.IsLocal(f.Path.Raw()) {
		t.Errorf("path %q is not local", f.Path.Raw())
	}
}

// checkNormalized holds what a scanner's report can become to the same rules as
// a real finding: a valid rule, a local path and text that is inert on a terminal.
func checkNormalized(t *testing.T, results []sarif.Result) {
	t.Helper()

	findings := normalizeAll(t, results)
	for _, f := range findings {
		checkFinding(t, f)
	}

	var out bytes.Buffer
	if err := render.Terminal(&out, findings); err != nil {
		t.Fatal(err)
	}

	if bytes.IndexByte(out.Bytes(), 0x1b) >= 0 {
		t.Errorf("rendered output holds a raw escape: %q", out.String())
	}
}

func FuzzParseZizmor(f *testing.F) {
	f.Add(fixture(f, "zizmor.sarif"))
	f.Add([]byte(zizmorSARIF("zizmor/a", "High", "x.yml", "1")))
	f.Add([]byte(zizmorSARIF(`zizmor/a\u001b[2J`, "Unknown", "./a/../x.yml", "7")))
	f.Add([]byte("null"))

	f.Fuzz(func(t *testing.T, data []byte) {
		results, err := parseZizmor(data)
		if err != nil {
			if !errors.Is(err, ErrMalformedOutput) {
				t.Fatalf("unexpected error: %v", err)
			}

			return
		}

		checkNormalized(t, results)
	})
}

func FuzzParseActionlint(f *testing.F) {
	f.Add(fixture(f, "actionlint.json"))
	f.Add([]byte(`[{"message":"\u001b[2Jm","filepath":"./x.yml","line":1,"kind":"expression"}]`))
	f.Add([]byte(`[{"message":"m","filepath":"x.yml","line":0,"kind":"syntax-check"}]`))
	f.Add([]byte("null"))

	f.Fuzz(func(t *testing.T, data []byte) {
		results, err := parseActionlint(data)
		if err != nil {
			if !errors.Is(err, ErrMalformedOutput) {
				t.Fatalf("unexpected error: %v", err)
			}

			return
		}

		checkNormalized(t, results)
	})
}
