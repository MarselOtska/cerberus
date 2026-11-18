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

func summarize(findings []review.Finding) []summary {
	out := make([]summary, 0, len(findings))
	for _, f := range findings {
		out = append(out, summary{f.RuleID, f.Severity, f.Path.Raw(), f.Line})
	}

	return out
}

// The fixtures are real output of zizmor 1.29.0 and actionlint 1.7.12.
func TestParseZizmorRealOutput(t *testing.T) {
	t.Parallel()

	got, err := parseZizmor(fixture(t, "zizmor.json"))
	if err != nil {
		t.Fatalf("parseZizmor() error = %v", err)
	}

	const path = ".github/workflows/bad.yml"

	want := []summary{
		{"zizmor/artipacked", review.SeverityMedium, path, 8},
		{"zizmor/excessive-permissions", review.SeverityMedium, path, 5},
		{"zizmor/dangerous-triggers", review.SeverityHigh, path, 2},
		{"zizmor/template-injection", review.SeverityHigh, path, 9},
		{"zizmor/template-injection", review.SeverityLow, path, 10},
		{"zizmor/unpinned-uses", review.SeverityHigh, path, 8},
	}
	if diff := cmp.Diff(want, summarize(got)); diff != "" {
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
	if diff := cmp.Diff(want, summarize(got)); diff != "" {
		t.Errorf("findings (-want +got):\n%s", diff)
	}
}

func zizmorJSON(ident, severity, kind, path string, row string) string {
	return `[{"ident":"` + ident + `","desc":"d","determinations":{"severity":"` + severity + `"},
	"locations":[{"symbolic":{"key":{"Local":{"verbatim_path":"` + path + `"}},"annotation":"a","kind":"` + kind + `"},
	"concrete":{"location":{"start_point":{"row":` + row + `}}}}]}]`
}

func TestParseZizmorMapping(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		data string
		want summary
	}{
		{"high", zizmorJSON("a-b", "High", "Primary", "./x.yml", "0"), summary{"zizmor/a-b", review.SeverityHigh, "x.yml", 1}},
		{"medium", zizmorJSON("a", "Medium", "Primary", "x.yml", "1"), summary{"zizmor/a", review.SeverityMedium, "x.yml", 2}},
		{"low", zizmorJSON("a", "Low", "Primary", "x.yml", "1"), summary{"zizmor/a", review.SeverityLow, "x.yml", 2}},
		{"informational", zizmorJSON("a", "Informational", "Primary", "x.yml", "1"), summary{"zizmor/a", review.SeverityLow, "x.yml", 2}},
		{"unknown is not low", zizmorJSON("a", "Unknown", "Primary", "x.yml", "1"), summary{"zizmor/a", review.SeverityMedium, "x.yml", 2}},
		{"odd ident", zizmorJSON("A b\\u001b", "High", "Primary", "x.yml", "1"), summary{"zizmor/unknown", review.SeverityHigh, "x.yml", 2}},
		{"long ident", zizmorJSON(strings.Repeat("a", 65), "High", "Primary", "x.yml", "1"), summary{"zizmor/unknown", review.SeverityHigh, "x.yml", 2}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := parseZizmor([]byte(tc.data))
			if err != nil {
				t.Fatalf("parseZizmor() error = %v", err)
			}

			if diff := cmp.Diff([]summary{tc.want}, summarize(got)); diff != "" {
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
		{"object", "{}"},
		{"array of numbers", "[1]"},
		{"trailing data", "[] []"},
		{"null element", "[null]"},
		{"severity not known", zizmorJSON("a", "Severe", "Primary", "x.yml", "0")},
		{"no primary location", zizmorJSON("a", "High", "Related", "x.yml", "0")},
		{"negative row", zizmorJSON("a", "High", "Primary", "x.yml", "-1")},
		{"huge row", zizmorJSON("a", "High", "Primary", "x.yml", "99999999999")},
		{"absolute path", zizmorJSON("a", "High", "Primary", "/etc/passwd", "0")},
		{"escaping path", zizmorJSON("a", "High", "Primary", "../x.yml", "0")},
		{"empty path", zizmorJSON("a", "High", "Primary", "", "0")},
		{"no local key", `[{"ident":"a","desc":"d","determinations":{"severity":"High"},
			"locations":[{"symbolic":{"key":{"Remote":{}},"kind":"Primary"}}]}]`},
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
		{"negative line", `[{"message":"m","filepath":"x.yml","line":-1,"kind":"expression"}]`},
		{"absolute path", `[{"message":"m","filepath":"/x.yml","line":1,"kind":"expression"}]`},
		{"escaping path", `[{"message":"m","filepath":"a/../../x.yml","line":1,"kind":"expression"}]`},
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

	for _, data := range []string{secret, `[{"ident":"` + secret + `"}]`, `["` + secret + `"]`} {
		for _, parse := range []func([]byte) ([]review.Finding, error){parseZizmor, parseActionlint} {
			_, err := parse([]byte(data))
			if err != nil && strings.Contains(err.Error(), secret) {
				t.Errorf("error quotes the input: %v", err)
			}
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

func checkParsed(t *testing.T, findings []review.Finding) {
	t.Helper()

	for _, f := range findings {
		if !ValidRuleID(f.RuleID) {
			t.Errorf("rule ID %q is not valid", f.RuleID)
		}

		if f.Severity < review.SeverityLow || f.Severity > review.SeverityCritical {
			t.Errorf("severity %d is not valid", f.Severity)
		}

		if f.Line < 0 {
			t.Errorf("line %d is negative", f.Line)
		}

		if !filepath.IsLocal(f.Path.Raw()) {
			t.Errorf("path %q is not local", f.Path.Raw())
		}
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
	f.Add(fixture(f, "zizmor.json"))
	f.Add([]byte(zizmorJSON("a", "High", "Primary", "x.yml", "0")))
	f.Add([]byte(zizmorJSON("a\\u001b[2J", "Unknown", "Primary", "./a/../x.yml", "7")))
	f.Add([]byte("null"))

	f.Fuzz(func(t *testing.T, data []byte) {
		findings, err := parseZizmor(data)
		if err != nil {
			if !errors.Is(err, ErrMalformedOutput) {
				t.Fatalf("unexpected error: %v", err)
			}

			return
		}

		checkParsed(t, findings)
	})
}

func FuzzParseActionlint(f *testing.F) {
	f.Add(fixture(f, "actionlint.json"))
	f.Add([]byte(`[{"message":"\u001b[2Jm","filepath":"./x.yml","line":1,"kind":"expression"}]`))
	f.Add([]byte("null"))

	f.Fuzz(func(t *testing.T, data []byte) {
		findings, err := parseActionlint(data)
		if err != nil {
			if !errors.Is(err, ErrMalformedOutput) {
				t.Fatalf("unexpected error: %v", err)
			}

			return
		}

		checkParsed(t, findings)
	})
}
