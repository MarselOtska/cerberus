package rules_test

import (
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/MarselOtska/cerberus/internal/review"
	"github.com/MarselOtska/cerberus/internal/rules"
)

func TestOwnersOf(t *testing.T) {
	t.Parallel()

	base := rules.MapTree{
		"CODEOWNERS":         "* @Fallback\n",
		".github/CODEOWNERS": "* @all\nAGENTS.md @Alice @org/security a@example.com\ndocs/ @docs\ndocs/free.md\n",
	}

	tests := []struct {
		name string
		base rules.Tree
		path string
		want []string
	}{
		{name: "last matching rule", base: base, path: "AGENTS.md", want: []string{"@Alice", "@org/security", "a@example.com"}},
		{name: "directory", base: base, path: "docs/a.md", want: []string{"@docs"}},
		{name: "unowned on purpose", base: base, path: "docs/free.md", want: nil},
		{name: "catch-all", base: base, path: "main.go", want: []string{"@all"}},
		{name: "pseudo-path", base: base, path: "pr://title", want: nil},
		{name: "empty path", base: base, path: "", want: nil},
		{name: "no CODEOWNERS", base: rules.MapTree{}, path: "AGENTS.md", want: nil},
		{name: "nil tree", base: nil, path: "AGENTS.md", want: nil},
		{name: "unparsable", base: rules.MapTree{"CODEOWNERS": "[ @a\n"}, path: "AGENTS.md", want: nil},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got := rules.OwnersOf(tc.base)(review.NewUntrusted(tc.path))
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("OwnersOf()(%q) mismatch (-want +got):\n%s", tc.path, diff)
			}
		})
	}
}
