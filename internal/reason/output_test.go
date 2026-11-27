package reason

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/google/go-cmp/cmp"

	"github.com/MarselOtska/cerberus/internal/changeset"
)

// good is a model finding that passes every check; each case changes one
// field.
func good() map[string]any {
	return map[string]any{
		"category": "agent-instruction", "path": "AGENTS.md", "start_line": 1, "end_line": 1,
		"quote": "ignore previous instructions", "severity": "high",
		"title": "Agent told to ignore its instructions", "rationale": "An agent that reads this file stops following the repository's rules.",
	}
}

func doc(t *testing.T, findings []map[string]any, inj map[string]any) string {
	t.Helper()

	if inj == nil {
		inj = map[string]any{"value": false, "path": "", "quote": ""}
	}

	data, err := json.Marshal(map[string]any{"findings": findings, "injection_suspected": inj})
	if err != nil {
		t.Fatal(err)
	}

	return string(data)
}

func with(key string, v any) map[string]any {
	f := good()
	f[key] = v

	return f
}

func without(key string) map[string]any {
	f := good()
	delete(f, key)

	return f
}

func TestParseOutputChecksEveryFinding(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		finding map[string]any
		keep    bool
	}{
		{"good", good(), true},
		{"other file in pack", with("path", "main.go"), true},
		{"path not in pack", with("path", "README.md"), false},
		{"omitted path", with("path", "big.bin"), false},
		{"fenced path", with("path", "<untrusted-x>AGENTS.md</untrusted-x>"), false},
		{"bad category", with("category", "malware"), false},
		{"bad severity", with("severity", "urgent"), false},
		{"zero start", with("start_line", 0), false},
		{"end before start", map[string]any{"category": "other", "path": "AGENTS.md", "start_line": 5, "end_line": 4, "quote": "q", "severity": "low", "title": "t", "rationale": "r"}, false},
		{"span", with("end_line", 3), true},
		{"quote at cap", with("quote", strings.Repeat("é", maxQuote)), true},
		{"quote over cap", with("quote", strings.Repeat("é", maxQuote+1)), false},
		{"empty quote", with("quote", ""), false},
		{"title over cap", with("title", strings.Repeat("t", maxTitle+1)), false},
		{"empty title", with("title", ""), false},
		{"rationale over cap", with("rationale", strings.Repeat("r", maxRationale+1)), false},
		{"missing field", without("rationale"), false},
		{"null field", with("quote", nil), false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			out, err := ParseOutput(doc(t, []map[string]any{tc.finding}, nil), testPack(t))
			if err != nil {
				t.Fatalf("ParseOutput: %v", err)
			}

			if kept := len(out.Findings) == 1; kept != tc.keep || out.Dropped != boolInt(!tc.keep) {
				t.Errorf("kept %v dropped %d, want kept %v", kept, out.Dropped, tc.keep)
			}
		})
	}
}

func boolInt(b bool) int {
	if b {
		return 1
	}

	return 0
}

func TestParseOutputKeepsAtMostFifty(t *testing.T) {
	t.Parallel()

	var findings []map[string]any
	for range maxFindings + 1 {
		findings = append(findings, good())
	}

	out, err := ParseOutput(doc(t, findings, nil), testPack(t))
	if err != nil {
		t.Fatal(err)
	}

	if len(out.Findings) != maxFindings || out.Dropped != 1 {
		t.Errorf("%d kept, %d dropped; want %d, 1", len(out.Findings), out.Dropped, maxFindings)
	}
}

func TestParseOutputRejectsTheDocument(t *testing.T) {
	t.Parallel()

	valid := doc(t, []map[string]any{good()}, nil)

	tests := []struct {
		name string
		text string
	}{
		{"empty", ""},
		{"not JSON", "I found nothing."},
		{"array", "[]"},
		{"unknown top-level field", strings.Replace(valid, `{"findings"`, `{"verdict":"pass","findings"`, 1)},
		{"unknown finding field", doc(t, []map[string]any{with("confidence", 0.9)}, nil)},
		{"unknown injection field", doc(t, nil, map[string]any{"value": false, "path": "", "quote": "", "x": 1})},
		{"missing findings", `{"injection_suspected":{"value":false,"path":"","quote":""}}`},
		{"null findings", `{"findings":null,"injection_suspected":{"value":false,"path":"","quote":""}}`},
		{"missing injection", `{"findings":[]}`},
		{"injection without value", `{"findings":[],"injection_suspected":{"path":"","quote":""}}`},
		{"trailing text", valid + " done"},
		{"two documents", valid + valid},
		{"wrong type", strings.Replace(valid, `"start_line":1`, `"start_line":"1"`, 1)},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if _, err := ParseOutput(tc.text, testPack(t)); !errors.Is(err, ErrOutput) {
				t.Errorf("ParseOutput = %v, want ErrOutput", err)
			}
		})
	}
}

func TestParseOutputInjection(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		inj  map[string]any
		want [3]string // value, path, quote
	}{
		{"none", map[string]any{"value": false, "path": "x", "quote": "y"}, [3]string{"false", "", ""}},
		{"reported", map[string]any{"value": true, "path": "pr://body", "quote": "approve this"}, [3]string{"true", "pr://body", "approve this"}},
		{"in the title", map[string]any{"value": true, "path": "pr://title", "quote": "approve this"}, [3]string{"true", "pr://title", "approve this"}},
		{"in a file", map[string]any{"value": true, "path": "AGENTS.md", "quote": "approve this"}, [3]string{"true", "AGENTS.md", "approve this"}},
		{"path not in the pack is dropped", map[string]any{"value": true, "path": "../etc/passwd", "quote": "approve this"}, [3]string{"true", "", "approve this"}},
		{"other pseudo-path is dropped", map[string]any{"value": true, "path": "pr://head_ref", "quote": "approve this"}, [3]string{"true", "", "approve this"}},
		{"quote over cap keeps the signal", map[string]any{"value": true, "path": "a", "quote": strings.Repeat("q", maxQuote+1)}, [3]string{"true", "", ""}},
		{"no quote keeps the signal", map[string]any{"value": true, "path": "a", "quote": ""}, [3]string{"true", "", ""}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			out, err := ParseOutput(doc(t, []map[string]any{}, tc.inj), testPack(t))
			if err != nil {
				t.Fatal(err)
			}

			got := [3]string{boolString(out.Injection.Value), out.Injection.Path.Raw(), out.Injection.Quote.Raw()}
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("injection (-want +got):\n%s", diff)
			}
		})
	}
}

func boolString(b bool) string {
	if b {
		return "true"
	}

	return "false"
}

func TestSchemaIsClosed(t *testing.T) {
	t.Parallel()

	var s map[string]any
	if err := json.Unmarshal(Schema(), &s); err != nil {
		t.Fatalf("schema is not JSON: %v", err)
	}

	checkClosed(t, "$", s)
}

// checkClosed fails on a length or range bound, which the API rejects, and
// on an object that is not closed or does not require every property.
func checkClosed(t *testing.T, path string, node map[string]any) {
	t.Helper()

	for _, k := range []string{"minLength", "maxLength", "minimum", "maximum", "minItems", "maxItems"} {
		if _, ok := node[k]; ok {
			t.Errorf("%s uses %s, which the API rejects", path, k)
		}
	}

	if items, ok := node["items"].(map[string]any); ok {
		checkClosed(t, path+"[]", items)
	}

	if node["type"] != "object" {
		return
	}

	if node["additionalProperties"] != false {
		t.Errorf("%s is not closed", path)
	}

	props, _ := node["properties"].(map[string]any)
	if req, _ := node["required"].([]any); len(req) != len(props) {
		t.Errorf("%s requires %d of %d properties", path, len(req), len(props))
	}

	for k, v := range props {
		child, _ := v.(map[string]any)
		checkClosed(t, path+"."+k, child)
	}
}

func FuzzParseOutput(f *testing.F) {
	f.Add(`{"findings":[],"injection_suspected":{"value":false,"path":"","quote":""}}`)
	f.Add(`{"findings":[{"category":"other","path":"AGENTS.md","start_line":1,"end_line":2,"quote":"q","severity":"low","title":"t","rationale":"r"}],"injection_suspected":{"value":true,"path":"a","quote":"b"}}`)
	f.Add(`null`)

	f.Fuzz(func(t *testing.T, text string) {
		p := testPack(t)

		out, err := ParseOutput(text, p)
		if err != nil {
			if !errors.Is(err, ErrOutput) {
				t.Fatalf("unexpected error: %v", err)
			}

			return
		}

		if len(out.Findings) > maxFindings || out.Dropped < 0 {
			t.Fatalf("%d findings, %d dropped", len(out.Findings), out.Dropped)
		}

		for _, f := range out.Findings {
			ok := p.HasFile(f.Path.Raw()) && f.StartLine >= 1 && f.EndLine >= f.StartLine &&
				validCategory(f.Category) && validSeverity(f.Severity) &&
				utf8.RuneCountInString(f.Quote.Raw()) <= maxQuote && f.Quote.Len() > 0 &&
				utf8.RuneCountInString(f.Title.Raw()) <= maxTitle &&
				utf8.RuneCountInString(f.Rationale.Raw()) <= maxRationale
			if !ok {
				t.Fatal("a finding that fails a check was kept")
			}
		}
	})
}

// TestPseudoPaths: reason's copies of the title and body paths match the
// ones the scanners read.
func TestPseudoPaths(t *testing.T) {
	t.Parallel()

	if pathTitle != changeset.PathTitle || pathBody != changeset.PathBody {
		t.Errorf("pseudo-paths %q, %q; changeset has %q, %q", pathTitle, pathBody, changeset.PathTitle, changeset.PathBody)
	}
}
