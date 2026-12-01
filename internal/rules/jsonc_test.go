package rules_test

import (
	"encoding/json"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/MarselOtska/cerberus/internal/rules"
)

func TestStripJSONC(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name, in, want string
	}{
		{"plain JSON is kept", `{"a": [1, 2], "b": "x"}`, `{"a": [1, 2], "b": "x"}`},
		{"line comment", "{\"a\": 1 // one\n}", "{\"a\": 1       \n}"},
		{"block comment over lines", "{/* a\nb */\"a\": 1}", "{    \n    \"a\": 1}"},
		{"comment markers in a string stay", `{"u": "http://x/*y*/"}`, `{"u": "http://x/*y*/"}`},
		{"escaped quote in a string", `{"a": "q\"//"} // c`, `{"a": "q\"//"}     `},
		{"trailing comma in object", `{"a": 1,}`, `{"a": 1 }`},
		{"trailing comma in array before a comment", "[1, 2, // x\n]", "[1, 2      \n]"},
		{"trailing comma inside a string stays", `{"a": ",}"}`, `{"a": ",}"}`},
		{"unterminated block comment runs to the end", `{"a": 1} /* x`, `{"a": 1}     `},
		{"unterminated string is left alone", `{"a": "x // y`, `{"a": "x // y`},
		{"comma between values stays", `[1 , 2]`, `[1 , 2]`},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if diff := cmp.Diff(tc.want, string(rules.StripJSONC([]byte(tc.in)))); diff != "" {
				t.Errorf("(-want +got):\n%s", diff)
			}
		})
	}
}

// A devcontainer.json in the style VS Code writes decodes after stripping.
func TestStripJSONCDecodes(t *testing.T) {
	t.Parallel()

	in := `{
	// The image.
	"image": "mcr.microsoft.com/devcontainers/go:1",
	/* Runs once. */
	"postCreateCommand": ["go", "mod", "download",],
}`

	var got map[string]any
	if err := json.Unmarshal(rules.StripJSONC([]byte(in)), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}

	want := map[string]any{
		"image":             "mcr.microsoft.com/devcontainers/go:1",
		"postCreateCommand": []any{"go", "mod", "download"},
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("(-want +got):\n%s", diff)
	}
}

// FuzzStripJSONC checks that stripping keeps the length and every newline,
// only ever writes spaces, and leaves valid JSON as it is.
func FuzzStripJSONC(f *testing.F) {
	for _, seed := range []string{
		"", `{"a": [1, 2,], /* c */ "b": "x//y"} // t`, "[\"\\\"\", /*", "{\"a\":\"\\", "//\r\n,]",
	} {
		f.Add([]byte(seed))
	}

	f.Fuzz(func(t *testing.T, in []byte) {
		out := rules.StripJSONC(in)
		if len(out) != len(in) {
			t.Fatalf("length %d, want %d", len(out), len(in))
		}

		for i := range in {
			if out[i] != in[i] && (out[i] != ' ' || in[i] == '\n') {
				t.Fatalf("byte %d: %#x became %#x", i, in[i], out[i])
			}
		}

		if json.Valid(in) && string(out) != string(in) {
			t.Fatalf("valid JSON changed")
		}
	})
}
