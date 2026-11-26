package github

import (
	"errors"
	"strings"
	"testing"
)

func TestNextLink(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		header string
		want   string
		err    error
	}{
		{"empty", "", "", nil},
		{"github", `<https://api.github.com/x?page=2>; rel="next", <https://api.github.com/x?page=5>; rel="last"`, "https://api.github.com/x?page=2", nil},
		{"next second", `<https://a/1>; rel="prev", <https://a/3>; rel="next"`, "https://a/3", nil},
		{"last only", `<https://a/5>; rel="last"`, "", nil},
		{"unquoted", `<https://a/2>; rel=next`, "https://a/2", nil},
		{"case", `<https://a/2>; REL="Next"`, "https://a/2", nil},
		{"rel list", `<https://a/2>; rel="prev next"`, "https://a/2", nil},
		{"comma in quotes", `<https://a/1>; title="a, b"; rel="last", <https://a/2>; rel="next"`, "https://a/2", nil},
		{"next in title only", `<https://a/1>; title="rel=next"`, "", nil},
		{"no bracket", `https://a/2; rel="next"`, "", ErrResponse},
		{"unclosed bracket", `<https://a/2; rel="next"`, "", ErrResponse},
		{"unclosed quote", `<https://a/2>; rel="next`, "", ErrResponse},
		{"empty target", `<>; rel="next"`, "", ErrResponse},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := nextLink(tt.header)
			if got != tt.want || !errors.Is(err, tt.err) {
				t.Fatalf("nextLink = %q, %v; want %q, %v", got, err, tt.want, tt.err)
			}
		})
	}
}

// FuzzNextLink checks that the parser never panics, and that a link it
// returns is text of the header between angle brackets, so it cannot invent
// a target.
func FuzzNextLink(f *testing.F) {
	for _, seed := range []string{
		`<https://api.github.com/x?page=2>; rel="next", <https://api.github.com/x?page=5>; rel="last"`,
		`<a>; title="x\"y, z"; rel=next`,
		`<`, `"`, `,,,`, `<>;rel=next`,
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, header string) {
		got, err := nextLink(header)
		if err != nil {
			if got != "" {
				t.Fatalf("link %q returned with error %v", got, err)
			}

			return
		}

		if got != "" && !strings.Contains(header, "<"+got+">") {
			t.Fatalf("link %q is not a bracketed target of %q", got, header)
		}

		if strings.ContainsRune(got, '>') {
			t.Fatalf("link %q holds a closing bracket", got)
		}
	})
}
