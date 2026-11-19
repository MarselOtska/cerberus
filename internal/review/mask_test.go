package review_test

import (
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/MarselOtska/cerberus/internal/review"
)

func untrusted(values ...string) []review.Untrusted {
	out := make([]review.Untrusted, 0, len(values))
	for _, v := range values {
		out = append(out, review.NewUntrusted(v))
	}

	return out
}

func TestMask(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		text    string
		secrets []string
		want    string
	}{
		{name: "no secrets", text: "key = abc", secrets: nil, want: "key = abc"},
		{name: "empty secret is ignored", text: "key = abc", secrets: []string{""}, want: "key = abc"},
		{name: "one occurrence", text: "key = abc123", secrets: []string{"abc123"}, want: "key = [REDACTED]"},
		{name: "every occurrence", text: "a=s3cr3t b=s3cr3t", secrets: []string{"s3cr3t"}, want: "a=[REDACTED] b=[REDACTED]"},
		{name: "secret absent", text: "nothing here", secrets: []string{"s3cr3t"}, want: "nothing here"},
		{name: "longest first", text: "token=abcdef", secrets: []string{"abc", "abcdef"}, want: "token=[REDACTED]"},
		{name: "longest first whatever the order", text: "token=abcdef", secrets: []string{"abcdef", "abc"}, want: "token=[REDACTED]"},
		{name: "overlapping secrets leave no part of either", text: "xabcdx", secrets: []string{"abc", "bcd"}, want: "x[REDACTED]x"},
		{name: "overlapping occurrences of one secret", text: "aaaa", secrets: []string{"aaa"}, want: "[REDACTED]"},
		{name: "adjacent secrets stay two", text: "abcdef", secrets: []string{"abc", "def"}, want: "[REDACTED][REDACTED]"},
		{name: "whole text", text: "abc", secrets: []string{"abc"}, want: "[REDACTED]"},
		{name: "multibyte", text: "pass=pässwörd!", secrets: []string{"pässwörd"}, want: "pass=[REDACTED]!"},
		{name: "empty text", text: "", secrets: []string{"abc"}, want: ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got := review.NewUntrusted(tt.text).Mask(untrusted(tt.secrets...))
			if diff := cmp.Diff(tt.want, got.Raw()); diff != "" {
				t.Errorf("Mask() (-want +got):\n%s", diff)
			}
		})
	}
}

// Overlapping occurrences of one secret share one span, so a run of them costs
// no memory; past the span cap the text is redacted whole.
func TestMaskBoundsItsSpans(t *testing.T) {
	t.Parallel()

	run := strings.Repeat("a", 1<<22)
	if got := review.NewUntrusted("x" + run + "x").Mask(untrusted("aaaa")).Raw(); got != "x"+review.Redacted+"x" {
		t.Errorf("Mask(run) = %.40q, want one placeholder", got)
	}

	many := strings.Repeat("ab_", 1<<20+1)
	if got := review.NewUntrusted(many).Mask(untrusted("ab")).Raw(); got != review.Redacted {
		t.Errorf("Mask(many) = %.40q, want the whole text redacted", got)
	}

	under := strings.Repeat("ab_", 1<<20)
	if got := review.NewUntrusted(under).Mask(untrusted("ab")).Raw(); got != strings.Repeat(review.Redacted+"_", 1<<20) {
		t.Errorf("Mask(under) = %.40q, want each occurrence redacted", got)
	}
}

// Mask returns a copy: the original keeps its content.
func TestMaskLeavesTheOriginal(t *testing.T) {
	t.Parallel()

	orig := review.NewUntrusted("key=abc")
	_ = orig.Mask(untrusted("abc"))

	if got := orig.Raw(); got != "key=abc" {
		t.Errorf("original Raw() = %q, want %q", got, "key=abc")
	}

	var zero review.Untrusted
	if got := zero.Mask(untrusted("abc")).Raw(); got != "" {
		t.Errorf("zero Mask().Raw() = %q, want empty", got)
	}
}

// FuzzMask holds the masking promise: once the placeholders are taken out, no
// secret is left in the output. A secret that is part of the placeholder itself,
// such as "RED", can only be found inside one, so the placeholders are replaced
// by their brackets, which no checked secret contains.
func FuzzMask(f *testing.F) {
	f.Add("key = abc123 abc", "abc123", "abc")
	f.Add("xabcdx", "abc", "bcd")
	f.Add("aaaa", "aaa", "")
	f.Add("REDACTED", "RED", "ACT")

	f.Fuzz(func(t *testing.T, text, a, b string) {
		got := review.NewUntrusted(text).Mask(untrusted(a, b)).Raw()
		rest := strings.ReplaceAll(got, review.Redacted, "[]")

		for _, s := range []string{a, b} {
			if s == "" || strings.ContainsAny(s, "[]") {
				continue
			}

			if strings.Contains(rest, s) {
				t.Errorf("Mask(%q, %q, %q) = %q, still holds %q", text, a, b, got, s)
			}
		}
	})
}
