package gitleaks

import (
	"errors"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// leak is one report entry with every field gitleaks 8.30.1 writes in dir mode.
// The values are not secrets: the decoder checks shapes, not what a rule matches.
func leak(over map[string]string) string {
	fields := map[string]string{
		"RuleID":      `"aws-access-token"`,
		"Description": `"Identified a pattern"`,
		"StartLine":   `2`,
		"EndLine":     `2`,
		"StartColumn": `9`,
		"EndColumn":   `28`,
		"Match":       `"aws = notreal"`,
		"Secret":      `"notreal"`,
		"File":        `"scan/repo/a.txt"`,
		"SymlinkFile": `""`,
		"Commit":      `""`,
		"Entropy":     `3.5`,
		"Author":      `""`,
		"Email":       `""`,
		"Date":        `""`,
		"Message":     `""`,
		"Tags":        `[]`,
		"Fingerprint": `"scan/repo/a.txt:aws-access-token:2"`,
	}

	for k, v := range over {
		if v == "" {
			delete(fields, k)

			continue
		}

		fields[k] = v
	}

	parts := make([]string, 0, len(fields))
	for k, v := range fields {
		parts = append(parts, `"`+k+`":`+v)
	}

	return "{" + strings.Join(parts, ",") + "}"
}

type row struct {
	Rule, File, Secret string
	Start, End         int
}

func rows(leaks []Leak) []row {
	out := make([]row, 0, len(leaks))
	for _, l := range leaks {
		out = append(out, row{l.RuleID, l.File, l.Secret.Raw(), l.StartLine, l.EndLine})
	}

	return out
}

func TestDecode(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		in   string
		want []row
	}{
		{name: "empty report", in: "[]\n", want: []row{}},
		{name: "one leak", in: "[" + leak(nil) + "]", want: []row{{"aws-access-token", "scan/repo/a.txt", "notreal", 2, 2}}},
		{
			name: "a multi-line secret",
			in:   "[" + leak(map[string]string{"RuleID": `"private-key"`, "StartLine": "3", "EndLine": "7"}) + "]",
			want: []row{{"private-key", "scan/repo/a.txt", "notreal", 3, 7}},
		},
		{
			// A rule that matches only the file name reports no line and no secret.
			name: "a path rule",
			in: "[" + leak(map[string]string{
				"RuleID": `"pkcs12-file"`, "StartLine": "0", "EndLine": "0", "StartColumn": "0", "EndColumn": "0",
				"Secret": `""`, "Match": `"file detected: scan/repo/k.p12"`,
			}) + "]",
			want: []row{{"pkcs12-file", "scan/repo/a.txt", "", 0, 0}},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := Decode([]byte(tc.in))
			if err != nil {
				t.Fatalf("Decode() error = %v", err)
			}

			if diff := cmp.Diff(tc.want, rows(got)); diff != "" {
				t.Errorf("leaks (-want +got):\n%s", diff)
			}
		})
	}
}

func TestDecodeRejects(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		in   string
	}{
		{name: "empty", in: ""},
		{name: "null", in: "null"},
		{name: "an object", in: "{}"},
		{name: "two values", in: "[] []"},
		{name: "trailing text", in: "[]x"},
		{name: "an unknown field", in: "[" + strings.TrimSuffix(leak(nil), "}") + `,"Extra":1}]`},
		{name: "a missing rule", in: "[" + leak(map[string]string{"RuleID": ""}) + "]"},
		{name: "an empty rule", in: "[" + leak(map[string]string{"RuleID": `""`}) + "]"},
		{name: "a rule outside the charset", in: "[" + leak(map[string]string{"RuleID": `"aws\u001b[2J"`}) + "]"},
		{name: "an upper-case rule", in: "[" + leak(map[string]string{"RuleID": `"AWS"`}) + "]"},
		{name: "a long rule", in: "[" + leak(map[string]string{"RuleID": `"` + strings.Repeat("a", 65) + `"`}) + "]"},
		{name: "no file", in: "[" + leak(map[string]string{"File": `""`}) + "]"},
		{name: "a negative line", in: "[" + leak(map[string]string{"StartLine": "-1"}) + "]"},
		{name: "an end before the start", in: "[" + leak(map[string]string{"StartLine": "3", "EndLine": "2"}) + "]"},
		{name: "a huge line", in: "[" + leak(map[string]string{"StartLine": "2000000000", "EndLine": "2000000000"}) + "]"},
		{name: "a fractional line", in: "[" + leak(map[string]string{"StartLine": "2.5"}) + "]"},
		{name: "a negative column", in: "[" + leak(map[string]string{"StartColumn": "-1"}) + "]"},
		{name: "a secret with no line", in: "[" + leak(map[string]string{"StartLine": "0", "EndLine": "0"}) + "]"},
		{name: "a line with no secret", in: "[" + leak(map[string]string{"Secret": `""`}) + "]"},
		{name: "a commit", in: "[" + leak(map[string]string{"Commit": `"abc"`}) + "]"},
		{name: "an author", in: "[" + leak(map[string]string{"Author": `"x"`}) + "]"},
		{name: "an email", in: "[" + leak(map[string]string{"Email": `"x"`}) + "]"},
		{name: "a date", in: "[" + leak(map[string]string{"Date": `"x"`}) + "]"},
		{name: "a message", in: "[" + leak(map[string]string{"Message": `"x"`}) + "]"},
		{name: "a symlink", in: "[" + leak(map[string]string{"SymlinkFile": `"x"`}) + "]"},
		{name: "a wrong type", in: "[" + leak(map[string]string{"Secret": "1"}) + "]"},
		{name: "a null entry", in: "[null]"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := Decode([]byte(tc.in))
			if !errors.Is(err, ErrMalformed) {
				t.Fatalf("Decode() = %v, %v; want ErrMalformed", rows(got), err)
			}
		})
	}
}

// The error is fixed text, so it never repeats the report it rejects.
func TestDecodeErrorQuotesNothing(t *testing.T) {
	t.Parallel()

	_, err := Decode([]byte(`[{"RuleID":"\u001b[31mquoted"}]`))
	if err == nil || err.Error() != ErrMalformed.Error() {
		t.Fatalf("Decode() error = %v, want exactly %v", err, ErrMalformed)
	}
}

func FuzzDecode(f *testing.F) {
	f.Add([]byte("[]"))
	f.Add([]byte("[" + leak(nil) + "]"))
	f.Add([]byte("[" + leak(map[string]string{"StartLine": "0", "EndLine": "0", "Secret": `""`}) + "]"))
	f.Add([]byte("null"))

	f.Fuzz(func(t *testing.T, data []byte) {
		leaks, err := Decode(data)
		if err != nil {
			if !errors.Is(err, ErrMalformed) {
				t.Fatalf("unexpected error: %v", err)
			}

			return
		}

		for _, l := range leaks {
			pathRule := l.StartLine == 0 && l.EndLine == 0 && l.Secret.Len() == 0
			lineRule := l.StartLine >= 1 && l.StartLine <= l.EndLine && l.EndLine <= maxLine && l.Secret.Len() > 0

			if !validRule(l.RuleID) || l.File == "" || (!pathRule && !lineRule) {
				t.Fatalf("decoded an invalid leak: %+v", rows([]Leak{l}))
			}
		}
	})
}

func TestDecodeKeepsColumnsAndDecoding(t *testing.T) {
	t.Parallel()

	tests := []struct {
		tags string
		want bool
	}{
		{tags: `[]`, want: false},
		{tags: `["decoded:base64","decode-depth:1"]`, want: true},
		{tags: `["decoded:hex"]`, want: true},
		{tags: `["decode-depth:1"]`, want: false},
	}

	for _, tt := range tests {
		got, err := Decode([]byte("[" + leak(map[string]string{"Tags": tt.tags}) + "]"))
		if err != nil {
			t.Fatalf("Decode(%s): %v", tt.tags, err)
		}

		if len(got) != 1 || got[0].Decoded != tt.want || got[0].StartColumn != 9 || got[0].EndColumn != 28 {
			t.Errorf("Decode(%s) = %+v, want Decoded %v and columns 9, 28", tt.tags, rows(got), tt.want)
		}
	}
}
