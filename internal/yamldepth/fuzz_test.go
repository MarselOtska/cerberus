package yamldepth_test

import (
	"errors"
	"testing"

	"github.com/goccy/go-yaml/ast"
	"github.com/goccy/go-yaml/parser"

	"github.com/MarselOtska/cerberus/internal/yamldepth"
)

// FuzzParse checks that Parse agrees with goccy's ParseBytes on every input
// it does not refuse as too deep or too many tokens, and that it refuses as
// too deep only input of more than MaxDepth bytes.
func FuzzParse(f *testing.F) {
	for _, s := range []string{
		"a: 1\n", "x: [[1], {a: [2]}]\n", "- - - x\n", "a:\n  b:\n    - c\n", "x: \"[[[\" # ]]]\n",
		"x: |\n  [[[\n", "a: [\n", "%YAML 1.2\n---\na: 1\n", "a: &x 1\nb: *x\n",
	} {
		f.Add([]byte(s))
	}

	f.Fuzz(func(t *testing.T, src []byte) {
		file, err := yamldepth.Parse(src)

		if refused(t, src, file, err) {
			return
		}

		want, wantErr := parser.ParseBytes(src, 0)
		if (err == nil) != (wantErr == nil) || (file == nil) != (want == nil) {
			t.Fatalf("Parse err %v, ParseBytes err %v", err, wantErr)
		}

		if err == nil && len(file.Docs) != len(want.Docs) {
			t.Fatalf("Parse gave %d documents, ParseBytes %d", len(file.Docs), len(want.Docs))
		}
	})
}

// refused reports whether Parse refused src at a cap, and fails t when the
// refusal is not well formed.
func refused(t *testing.T, src []byte, file *ast.File, err error) bool {
	t.Helper()

	var deep *yamldepth.TooDeepError
	if errors.As(err, &deep) {
		if file != nil || deep.Line < 1 || len(src) <= yamldepth.MaxDepth {
			t.Fatalf("too deep at line %d with %d bytes", deep.Line, len(src))
		}

		return true
	}

	var many *yamldepth.TooManyTokensError
	if errors.As(err, &many) {
		if file != nil || many.Line < 1 {
			t.Fatalf("too many tokens at line %d", many.Line)
		}

		return true
	}

	return false
}
