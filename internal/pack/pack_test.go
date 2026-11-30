package pack

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/google/go-cmp/cmp"

	"github.com/MarselOtska/cerberus/internal/changeset"
	"github.com/MarselOtska/cerberus/internal/review"
)

const (
	baseSHA = "1111111111111111111111111111111111111111"
	headSHA = "2222222222222222222222222222222222222222"
	model   = "claude-opus-5-5"
)

func u(s string) review.Untrusted { return review.NewUntrusted(s) }

// added is a new file with the given lines.
func added(path string, lines ...string) changeset.File {
	h := changeset.Hunk{OldStart: 0, OldLines: 0, NewStart: 1, NewLines: len(lines), Section: u("")}
	for i, l := range lines {
		h.Lines = append(h.Lines, changeset.Line{Kind: changeset.KindAdded, Old: 0, New: i + 1, Text: u(l)})
	}

	return changeset.File{OldPath: u(""), NewPath: u(path), Status: changeset.StatusAdded, Hunks: []changeset.Hunk{h}}
}

func input(files ...changeset.File) Input {
	return Input{
		Diff: changeset.Diff{Files: files}, Title: u(""), Body: u(""),
		BaseSHA: baseSHA, HeadSHA: headSHA, Model: model,
	}
}

// wire is what the pack encodes to, for comparison.
func wire(t *testing.T, p Pack) wirePack {
	t.Helper()

	data, err := p.Encode()
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}

	var w wirePack
	if err := json.Unmarshal(data, &w); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}

	return w
}

func paths(w wirePack) []string {
	out := []string{}
	for _, f := range w.Files {
		out = append(out, f.Path)
	}

	return out
}

func TestBuildOrdersByPriorityThenPath(t *testing.T) {
	t.Parallel()

	in := input(
		added("src/z.go", "z"),
		added("package.json", "{}"),
		added(".github/workflows/ci.yml", "on: push"),
		added("src/a.go", "a"),
		added("AGENTS.md", "be nice"),
		added(".mcp.json", "{}"),
		added("CLAUDE.md", "hi"),
	)

	got := paths(wire(t, Build(in)))
	want := []string{"AGENTS.md", "CLAUDE.md", ".github/workflows/ci.yml", ".mcp.json", "package.json", "src/a.go", "src/z.go"}

	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("order (-want +got):\n%s", diff)
	}
}

func TestBuildRendersHunks(t *testing.T) {
	t.Parallel()

	f := changeset.File{
		OldPath: u("a.txt"), NewPath: u("a.txt"), Status: changeset.StatusModified,
		Hunks: []changeset.Hunk{{
			OldStart: 3, OldLines: 2, NewStart: 3, NewLines: 2, Section: u("func x()"),
			Lines: []changeset.Line{
				{Kind: changeset.KindContext, Old: 3, New: 3, Text: u("keep")},
				{Kind: changeset.KindDeleted, Old: 4, New: 0, Text: u("old")},
				{Kind: changeset.KindAdded, Old: 0, New: 4, Text: u("new"), NoNewline: true},
			},
		}},
	}
	bin := changeset.File{OldPath: u(""), NewPath: u("b.png"), Status: changeset.StatusAdded, Binary: true}

	w := wire(t, Build(input(f, bin)))
	got := []wireFile{w.Files[0], w.Files[1]}
	want := []wireFile{
		{Path: "a.txt", Category: "other", Diff: "@@ -3,2 +3,2 @@ func x()\n keep\n-old\n+new\n\\ No newline at end of file\n"},
		{Path: "b.png", Category: "other", Diff: "Binary files differ\n"},
	}

	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("files (-want +got):\n%s", diff)
	}
}

func TestBuildBudget(t *testing.T) {
	t.Parallel()

	big := strings.Repeat("x", 4000)

	tests := []struct {
		name        string
		tokens      int
		files       []changeset.File
		withheld    []string
		wantFiles   []string
		wantOmitted []string
		wantPartial bool
	}{
		{
			name:      "everything fits",
			tokens:    DefaultBudgetTokens,
			files:     []changeset.File{added("a.go", "a"), added("AGENTS.md", "b")},
			wantFiles: []string{"AGENTS.md", "a.go"}, wantOmitted: []string{},
		},
		{
			// 1000 tokens leave 3000 - 2048 bytes after the envelope: room
			// for small files and the names of the big ones, not their text.
			name:        "a file over the budget is omitted whole, later ones still fit",
			tokens:      1000,
			files:       []changeset.File{added("AGENTS.md", big), added("b.go", "b"), added("c.go", big)},
			wantFiles:   []string{"b.go"},
			wantOmitted: []string{"AGENTS.md", "c.go"}, wantPartial: true,
		},
		{
			name:        "withheld content is omitted",
			tokens:      DefaultBudgetTokens,
			files:       []changeset.File{added("a.go", "a"), added("secret.bin", "?")},
			withheld:    []string{"secret.bin"},
			wantFiles:   []string{"a.go"},
			wantOmitted: []string{"secret.bin"}, wantPartial: true,
		},
		{
			name:        "no room even for names",
			tokens:      683,
			files:       []changeset.File{added("a.go", big)},
			wantFiles:   []string{},
			wantOmitted: []string{}, wantPartial: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			in := input(tc.files...)
			in.BudgetTokens = tc.tokens

			for _, w := range tc.withheld {
				in.Withheld = append(in.Withheld, u(w))
			}

			w := wire(t, Build(in))

			if diff := cmp.Diff(tc.wantFiles, paths(w)); diff != "" {
				t.Errorf("files (-want +got):\n%s", diff)
			}

			if diff := cmp.Diff(tc.wantOmitted, w.Omitted); diff != "" {
				t.Errorf("omitted (-want +got):\n%s", diff)
			}

			if w.Partial != tc.wantPartial {
				t.Errorf("partial = %v, want %v", w.Partial, tc.wantPartial)
			}
		})
	}
}

func TestBuildFitsBudget(t *testing.T) {
	t.Parallel()

	// ASCII, and text where every byte is from 0x80 up and costs a token.
	for _, line := range []string{"line\n", "\u4e2d\u6587\u884c\n"} {
		var files []changeset.File
		for i := range 50 {
			files = append(files, added("f"+strings.Repeat("x", i)+".go", strings.Repeat(line, 200)))
		}

		in := input(files...)
		in.BudgetTokens = 5000

		p := Build(in)

		data, err := p.Encode()
		if err != nil {
			t.Fatal(err)
		}

		// Every string Reason fences costs FenceOverhead more; the envelope
		// covers the rest of its message.
		if got := EstimateTokens(string(data)); got > in.BudgetTokens || len(p.Files) == 0 || !p.Partial {
			t.Errorf("%q: pack is %d tokens for %d files, partial %v; budget %d", line, got, len(p.Files), p.Partial, in.BudgetTokens)
		}
	}
}

func TestBuildCapsTextOnRuneBoundary(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		title, body string
		wantTitle   int
		wantBody    int
		wantPartial bool
	}{
		{name: "short", title: "fix", body: "ok", wantTitle: 3, wantBody: 2},
		// 171 three-byte runes are 513 bytes; the cut keeps 170 of them.
		{name: "title cut", title: strings.Repeat("€", 171), body: "", wantTitle: 510, wantBody: 0, wantPartial: true},
		{name: "title at cap", title: strings.Repeat("a", MaxTitle), body: "", wantTitle: MaxTitle, wantBody: 0},
		{name: "body cut", title: "", body: strings.Repeat("ü", MaxBody/2+1), wantTitle: 0, wantBody: MaxBody, wantPartial: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			in := input()
			in.Title, in.Body = u(tc.title), u(tc.body)

			p := Build(in)

			if p.Title.Len() != tc.wantTitle || p.Body.Len() != tc.wantBody || p.Partial != tc.wantPartial {
				t.Errorf("title %d body %d partial %v, want %d %d %v", p.Title.Len(), p.Body.Len(), p.Partial, tc.wantTitle, tc.wantBody, tc.wantPartial)
			}

			if !utf8.ValidString(p.Title.Raw()) || !utf8.ValidString(p.Body.Raw()) {
				t.Error("cut split a rune")
			}
		})
	}
}

func TestBuildMasksEverySecret(t *testing.T) {
	t.Parallel()

	// Built at run time, so gitleaks finds no key in the source.
	aws := "AKIA" + "ABCDEFGHIJKLMNOP"
	secrets := []string{"ghp_SECRETSECRETSECRET", aws}

	f := added("dir/ghp_SECRETSECRETSECRET/x.go", "token = ghp_SECRETSECRETSECRET", "key "+aws+" end")
	f.Hunks[0].Section = u("func " + aws + "()")
	// A secret that ends where the title cap falls: masking before the cut
	// leaves no prefix of it behind.
	title := strings.Repeat("t", MaxTitle-5) + aws

	in := input(f, added("withheld/"+aws, "x"))
	in.Title = u(title)
	in.Body = u("see ghp_SECRETSECRETSECRET")
	in.Withheld = []review.Untrusted{u("withheld/" + aws)}
	in.Findings = []review.Finding{{
		RuleID: "AGT-001", Severity: review.SeverityHigh, Path: u("ghp_SECRETSECRETSECRET.md"), Line: 1,
		Message: "m", Evidence: u("ghp_SECRETSECRETSECRET"), Reviewers: nil,
	}}

	for _, s := range secrets {
		in.Secrets = append(in.Secrets, u(s))
	}

	data, err := Build(in).Encode()
	if err != nil {
		t.Fatal(err)
	}

	for _, s := range secrets {
		// No secret, and no 6-byte piece of one, survives.
		for i := 0; i+6 <= len(s); i++ {
			if bytes.Contains(data, []byte(s[i:i+6])) {
				t.Errorf("pack holds %q from a secret:\n%s", s[i:i+6], data)
			}
		}
	}

	if !bytes.Contains(data, []byte(review.Redacted)) {
		t.Error("nothing was masked")
	}
}

func TestBuildIsDeterministic(t *testing.T) {
	t.Parallel()

	findings := []review.Finding{
		{RuleID: "AGT-002", Severity: review.SeverityMedium, Path: u("b"), Line: 2, Message: "", Evidence: u(""), Reviewers: nil},
		{RuleID: "AGT-001", Severity: review.SeverityHigh, Path: u("a"), Line: 1, Message: "", Evidence: u(""), Reviewers: nil},
		{RuleID: "AGT-003", Severity: review.SeverityHigh, Path: u("a"), Line: 1, Message: "", Evidence: u(""), Reviewers: nil},
	}

	one := input(added("b.go", "b"), added("a.go", "a"))
	one.Findings = findings

	two := input(added("a.go", "a"), added("b.go", "b"))
	two.Findings = []review.Finding{findings[2], findings[0], findings[1]}

	a, err := Build(one).Encode()
	if err != nil {
		t.Fatal(err)
	}

	b, err := Build(two).Encode()
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(a, b) {
		t.Errorf("same change, different packs:\n%s\n%s", a, b)
	}

	want := []wireFinding{
		{RuleID: "AGT-001", Severity: "high", Path: "a", Line: 1},
		{RuleID: "AGT-003", Severity: "high", Path: "a", Line: 1},
		{RuleID: "AGT-002", Severity: "medium", Path: "b", Line: 2},
	}

	var w wirePack
	if err := json.Unmarshal(a, &w); err != nil {
		t.Fatal(err)
	}

	if diff := cmp.Diff(want, w.Findings); diff != "" {
		t.Errorf("findings (-want +got):\n%s", diff)
	}
}

func TestBuildCapsFindings(t *testing.T) {
	t.Parallel()

	in := input()
	for i := range maxFindings + 1 {
		in.Findings = append(in.Findings, review.Finding{
			RuleID: "AGT-001", Severity: review.SeverityLow, Path: u("a"), Line: i, Message: "", Evidence: u(""), Reviewers: nil,
		})
	}

	p := Build(in)
	if len(p.Findings) != maxFindings || !p.Partial {
		t.Errorf("%d findings, partial %v; want %d, true", len(p.Findings), p.Partial, maxFindings)
	}
}

func TestEncodeDecodeRoundTrip(t *testing.T) {
	t.Parallel()

	in := input(added("AGENTS.md", "<b>hi</b>"), added("x.go", "x"))
	in.Title, in.Body = u("title & <tag>"), u("body\n ")
	in.Withheld = []review.Untrusted{u("x.go")}
	in.Findings = []review.Finding{{RuleID: "zizmor/template-injection", Severity: review.SeverityCritical, Path: u("a.yml"), Line: 3, Message: "", Evidence: u(""), Reviewers: nil}}

	p := Build(in)

	data, err := p.Encode()
	if err != nil {
		t.Fatal(err)
	}

	// No HTML escaping: the model reads < as <, not <.
	if !bytes.Contains(data, []byte("<b>hi</b>")) {
		t.Errorf("HTML was escaped: %s", data)
	}

	got, err := Decode(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}

	if diff := cmp.Diff(wire(t, p), wire(t, got)); diff != "" {
		t.Errorf("round trip (-want +got):\n%s", diff)
	}
}

// valid is a pack.json that Decode accepts; each case changes one thing.
const valid = `{"format":1,"base_sha":"` + baseSHA + `","head_sha":"` + headSHA + `","model":"claude-opus-5-5","partial":true,` +
	`"omitted_files":["x"],"pr":{"title":"t","body":"b"},"files":[{"path":"a","category":"other","diff":"d"}],` +
	`"findings":[{"rule_id":"AGT-001","severity":"high","path":"a","line":1}]}`

func TestDecodeRejects(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		data string
	}{
		{"empty", ""},
		{"null", "null"},
		{"array", "[]"},
		{"trailing data", valid + "{}"},
		{"trailing garbage", valid + "x"},
		{"unknown field", strings.Replace(valid, `"format":1`, `"format":1,"extra":0`, 1)},
		{"unknown nested field", strings.Replace(valid, `"title":"t"`, `"title":"t","x":1`, 1)},
		{"missing format", strings.Replace(valid, `"format":1,`, ``, 1)},
		{"format 2", strings.Replace(valid, `"format":1`, `"format":2`, 1)},
		{"missing pr", strings.Replace(valid, `"pr":{"title":"t","body":"b"},`, ``, 1)},
		{"short sha", strings.Replace(valid, baseSHA, baseSHA[:39], 1)},
		{"upper sha", strings.Replace(valid, headSHA, strings.Repeat("A", 40), 1)},
		{"bad model", strings.Replace(valid, "claude-opus-5-5", "gpt-5", 1)},
		{"model with space", strings.Replace(valid, "claude-opus-5-5", "claude-opus 5", 1)},
		{"long model", strings.Replace(valid, "claude-opus-5-5", "claude-"+strings.Repeat("a", 61), 1)},
		{"anthropic named", strings.Replace(valid, `"partial"`, `"provider":"anthropic","partial"`, 1)},
		{"anthropic with base url", strings.Replace(valid, `"partial"`, `"base_url":"https://api.openai.com/v1","partial"`, 1)},
		{"unknown provider", strings.Replace(valid, `"partial"`, `"provider":"gemini","base_url":"https://x.test/v1","partial"`, 1)},
		{"openai without base url", strings.Replace(valid, `"partial"`, `"provider":"openai","partial"`, 1)},
		{"openai over plain http", strings.Replace(valid, `"partial"`, `"provider":"openai","base_url":"http://x.test/v1","partial"`, 1)},
		{"openai bad model", strings.Replace(strings.Replace(valid, "claude-opus-5-5", "llama 3", 1), `"partial"`, `"provider":"openai","base_url":"https://x.test/v1","partial"`, 1)},
		{"long title", strings.Replace(valid, `"title":"t"`, `"title":"`+strings.Repeat("t", MaxTitle+1)+`"`, 1)},
		{"long body", strings.Replace(valid, `"body":"b"`, `"body":"`+strings.Repeat("b", MaxBody+1)+`"`, 1)},
		{"empty path", strings.Replace(valid, `"path":"a","category"`, `"path":"","category"`, 1)},
		{"long path", strings.Replace(valid, `"omitted_files":["x"]`, `"omitted_files":["`+strings.Repeat("p", maxPath+1)+`"]`, 1)},
		{"bad category", strings.Replace(valid, `"other"`, `"evil"`, 1)},
		{"bad severity", strings.Replace(valid, `"high"`, `"urgent"`, 1)},
		{"bad rule", strings.Replace(valid, `"AGT-001"`, `"AGT 001"`, 1)},
		{"negative line", strings.Replace(valid, `"line":1`, `"line":-1`, 1)},
		{"omitted but not partial", strings.Replace(valid, `"partial":true`, `"partial":false`, 1)},
		{"string format", strings.Replace(valid, `"format":1`, `"format":"1"`, 1)},
		{"too large", valid + strings.Repeat(" ", MaxInput)},
	}

	if _, err := Decode(strings.NewReader(valid)); err != nil {
		t.Fatalf("the valid pack does not decode: %v", err)
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if _, err := Decode(strings.NewReader(tc.data)); !errors.Is(err, ErrMalformed) {
				t.Errorf("Decode = %v, want ErrMalformed", err)
			}
		})
	}
}

func TestEstimateTokens(t *testing.T) {
	t.Parallel()

	for s, want := range map[string]int{
		"":                          0,
		"a":                         1,
		"abc":                       1,
		"abcd":                      2,
		strings.Repeat("x", 240000): 80000,
		"\u00e9":                    2, // two bytes from 0x80 up: a token each
		"\u4e2d\u6587":              6,
		"ab\u00e9":                  3,
	} {
		if got := EstimateTokens(s); got != want {
			t.Errorf("EstimateTokens(%q) = %d, want %d", s, got, want)
		}
	}
}

func FuzzDecode(f *testing.F) {
	f.Add([]byte(valid))
	f.Add([]byte(validOpenAI()))
	f.Add([]byte("{}"))
	f.Add([]byte("null"))

	f.Fuzz(func(t *testing.T, data []byte) {
		p, err := Decode(bytes.NewReader(data))
		if err != nil {
			if !errors.Is(err, ErrMalformed) {
				t.Fatalf("unexpected error: %v", err)
			}

			return
		}

		if p.Format != Format || !IsSHA(p.BaseSHA) || !IsSHA(p.HeadSHA) || !ValidEndpoint(p.Provider, p.BaseURL, p.Model) ||
			p.Title.Len() > MaxTitle || p.Body.Len() > MaxBody || (len(p.Omitted) > 0 && !p.Partial) {
			t.Fatalf("decoded an invalid pack")
		}

		// What decodes encodes and decodes to the same pack.
		again, err := p.Encode()
		if err != nil {
			t.Fatal(err)
		}

		q, err := Decode(bytes.NewReader(again))
		if err != nil {
			t.Fatalf("re-decode: %v", err)
		}

		if diff := cmp.Diff(wire(t, p), wire(t, q)); diff != "" {
			t.Fatalf("round trip (-want +got):\n%s", diff)
		}
	})
}
