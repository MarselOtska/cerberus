package sarif

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

func fixture(tb testing.TB, name string) []byte {
	tb.Helper()

	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		tb.Fatal(err)
	}

	return data
}

// The fixtures are real output of zizmor 1.29.0.
func TestDecodeRealOutput(t *testing.T) {
	t.Parallel()

	got, err := Decode(fixture(t, "low-severity.sarif"))
	if err != nil {
		t.Fatalf("Decode() error = %v", err)
	}

	type row struct {
		Rule, Severity, URI string
		Line                int
	}

	rows := make([]row, 0, len(got))
	for _, r := range got {
		rows = append(rows, row{r.RuleID, r.Properties["zizmor/severity"], r.URI, r.StartLine})
	}

	const uri = "./.github/workflows/ci.yml"

	want := []row{
		{"zizmor/anonymous-definition", "Informational", uri, 6},
		{"zizmor/concurrency-limits", "Low", uri, 2},
	}
	if diff := cmp.Diff(want, rows); diff != "" {
		t.Errorf("results (-want +got):\n%s", diff)
	}
}

func doc(fields string) string {
	return `{"version":"2.1.0","runs":[{"results":[` + fields + `]}]}`
}

const oneLocation = `"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.yml"},"region":{"startLine":3}}}]`

func TestDecode(t *testing.T) {
	t.Parallel()

	one := Result{RuleID: "r", Level: "note", Properties: map[string]string{}, URI: "a.yml", StartLine: 3, Annotation: ""}

	tests := []struct {
		name string
		data string
		want []Result
	}{
		{"no results", doc(""), []Result{}},
		{"one result", doc(`{"ruleId":"r","level":"note",` + oneLocation + `}`), []Result{one}},
		{
			"the first location's message",
			doc(`{"ruleId":"r","level":"note","message":{"text":"not this"},"locations":[` +
				`{"message":{"text":"this"},"physicalLocation":{"artifactLocation":{"uri":"a.yml"},"region":{"startLine":3}}},` +
				`{"message":{"text":"nor this"},"physicalLocation":{"artifactLocation":{"uri":"b.yml"},"region":{"startLine":9}}}]}`),
			[]Result{{RuleID: "r", Level: "note", Properties: map[string]string{}, URI: "a.yml", StartLine: 3, Annotation: "this"}},
		},
		{"unknown fields", `{"version":"2.1.0","$schema":"x","runs":[{"tool":{},"results":[{"ruleId":"r","level":"note","extra":[1],` + oneLocation + `}]}]}`, []Result{one}},
		{
			"only string properties",
			doc(`{"ruleId":"r","level":"note","properties":{"a":"b","n":1,"o":{}},` + oneLocation + `}`),
			[]Result{{RuleID: "r", Level: "note", Properties: map[string]string{"a": "b"}, URI: "a.yml", StartLine: 3, Annotation: ""}},
		},
		{
			"first location wins",
			doc(`{"ruleId":"r","level":"note","locations":[` +
				`{"physicalLocation":{"artifactLocation":{"uri":"a.yml"},"region":{"startLine":3}}},` +
				`{"physicalLocation":{"artifactLocation":{"uri":"b.yml"},"region":{"startLine":9}}}]}`),
			[]Result{one},
		},
		{
			"every run",
			`{"version":"2.1.0","runs":[{"results":[{"ruleId":"r","level":"note",` + oneLocation + `}]},` +
				`{"results":[{"ruleId":"r","level":"note",` + oneLocation + `}]}]}`,
			[]Result{one, one},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := Decode([]byte(tc.data))
			if err != nil {
				t.Fatalf("Decode() error = %v", err)
			}

			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("Decode() (-want +got):\n%s", diff)
			}
		})
	}
}

func TestDecodeRejectsMalformed(t *testing.T) {
	t.Parallel()

	tests := []struct{ name, data string }{
		{"empty", ""},
		{"null", "null"},
		{"array", "[]"},
		{"not json", "this is not json"},
		{"trailing data", doc("") + " {}"},
		{"no version", `{"runs":[{"results":[]}]}`},
		{"other version", `{"version":"2.0.0","runs":[{"results":[]}]}`},
		{"no runs", `{"version":"2.1.0"}`},
		{"null runs", `{"version":"2.1.0","runs":null}`},
		{"empty runs", `{"version":"2.1.0","runs":[]}`},
		{"no results", `{"version":"2.1.0","runs":[{}]}`},
		{"null results", `{"version":"2.1.0","runs":[{"results":null}]}`},
		{"no rule", doc(`{` + oneLocation + `}`)},
		{"no locations", doc(`{"ruleId":"r"}`)},
		{"empty locations", doc(`{"ruleId":"r","locations":[]}`)},
		{"no physical location", doc(`{"ruleId":"r","locations":[{}]}`)},
		{"no uri", doc(`{"ruleId":"r","locations":[{"physicalLocation":{"region":{"startLine":1}}}]}`)},
		{"no line", doc(`{"ruleId":"r","locations":[{"physicalLocation":{"artifactLocation":{"uri":"a"}}}]}`)},
		{"line zero", doc(`{"ruleId":"r","locations":[{"physicalLocation":{"artifactLocation":{"uri":"a"},"region":{"startLine":0}}}]}`)},
		{"negative line", doc(`{"ruleId":"r","locations":[{"physicalLocation":{"artifactLocation":{"uri":"a"},"region":{"startLine":-1}}}]}`)},
		{"huge line", doc(`{"ruleId":"r","locations":[{"physicalLocation":{"artifactLocation":{"uri":"a"},"region":{"startLine":2147483648}}}]}`)},
		{"a message that is not an object", doc(`{"ruleId":"r","locations":[{"message":"x","physicalLocation":{"artifactLocation":{"uri":"a"},"region":{"startLine":3}}}]}`)},
		{"too large", strings.Repeat(" ", MaxInput+1)},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if _, err := Decode([]byte(tc.data)); !errors.Is(err, ErrMalformed) {
				t.Fatalf("Decode() error = %v, want %v", err, ErrMalformed)
			}
		})
	}
}

// A report quotes the pull request, so an error must not repeat any of it.
func TestDecodeErrorIsFixedText(t *testing.T) {
	t.Parallel()

	const secret = "attacker-controlled-text"

	for _, data := range []string{secret, `{"version":"` + secret + `"}`, doc(`{"ruleId":"` + secret + `"}`)} {
		_, err := Decode([]byte(data))
		if err == nil || strings.Contains(err.Error(), secret) {
			t.Errorf("Decode(%q) error = %v", data, err)
		}
	}
}

func FuzzDecode(f *testing.F) {
	f.Add(fixture(f, "findings.sarif"))
	f.Add(fixture(f, "low-severity.sarif"))
	f.Add([]byte(doc("")))
	f.Add([]byte("null"))

	f.Fuzz(func(t *testing.T, data []byte) {
		results, err := Decode(data)
		if err != nil {
			if !errors.Is(err, ErrMalformed) {
				t.Fatalf("unexpected error: %v", err)
			}

			return
		}

		for _, r := range results {
			if r.RuleID == "" || r.URI == "" || r.StartLine < 1 || r.StartLine > maxLine {
				t.Fatalf("decoded an invalid result: %+v", r)
			}
		}
	})
}
