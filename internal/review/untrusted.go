// Package review holds the domain types of a review: findings, evidence and
// verdicts. It performs no I/O and imports only an explicit allowlist of pure
// standard-library packages; depguard rule "domain-is-pure" enforces that.
package review

import (
	"cmp"
	"fmt"
	"log/slog"
	"slices"
	"strings"
)

// Untrusted is text that came from the pull request: file content, commit
// messages, branch names, PR title and body, and anything a model wrote after
// reading them. An attacker controls every byte of it.
//
// It is an opaque struct, not a string type, so string(u), u+"x", u[i:j] and
// range u do not compile. The only way to the bytes is Raw, which keeps every
// use greppable. A forbidigo rule in .golangci.yml fails lint on any call to
// Raw outside an allowlist of packages and files, and in internal/report only
// sanitize.go is on it.
//
// Every way of printing it yields a placeholder: all fmt verbs (Format), slog
// (LogValue), and encoding/json or any encoding.TextMarshaler user
// (MarshalText). The content sits behind a pointer, so even fmt printing an
// unexported Untrusted field, where it cannot call methods, shows an address
// and not the text.
//
// Untrusted has no unmarshal method on purpose: artifacts passed between jobs
// use explicit wire types that carry the content as a plain field.
type Untrusted struct {
	p *string
}

// NewUntrusted wraps PR-derived text.
func NewUntrusted(s string) Untrusted {
	return Untrusted{p: &s}
}

// Raw returns the attacker-controlled content. Call it only where the content
// is scanned, hashed, or escaped for output. The zero value returns "".
func (u Untrusted) Raw() string {
	if u.p == nil {
		return ""
	}

	return *u.p
}

// Len returns the content length in bytes.
func (u Untrusted) Len() int {
	return len(u.Raw())
}

// String returns a placeholder with the byte length, not the content.
func (u Untrusted) String() string {
	return fmt.Sprintf("[untrusted %d bytes]", u.Len())
}

// Format prints the placeholder for every fmt verb and flag, including %d, %x
// and %#v, which would otherwise reach the content.
func (u Untrusted) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte(u.String()))
}

// LogValue keeps slog from printing the content.
func (u Untrusted) LogValue() slog.Value {
	return slog.StringValue(u.String())
}

// MarshalText keeps encoding/json, as a value, struct field or map key, and
// slog's JSON handler from printing the content.
func (u Untrusted) MarshalText() ([]byte, error) {
	return []byte(u.String()), nil
}

// Redacted is what Mask puts in place of a secret.
const Redacted = "[REDACTED]"

// maskSpan is the byte range of one occurrence, or of overlapping occurrences,
// of a secret.
type maskSpan struct{ start, end int }

// appendSpans appends the occurrences of secret in text. The occurrences of
// one secret come in order, so one that overlaps the last joins its span
// instead of adding one. It reports false once the spans would pass
// maxMaskSpans.
func appendSpans(spans []maskSpan, text, secret string) ([]maskSpan, bool) {
	if secret == "" {
		return spans, true
	}

	first := len(spans)

	for from := 0; from < len(text); {
		i := strings.Index(text[from:], secret)
		if i < 0 {
			break
		}

		start := from + i
		end := start + len(secret)

		switch n := len(spans); {
		case n > first && start < spans[n-1].end:
			spans[n-1].end = end
		case n == maxMaskSpans:
			return nil, false
		default:
			spans = append(spans, maskSpan{start: start, end: end})
		}

		from = start + 1
	}

	return spans, true
}

// maxMaskSpans bounds the spans Mask keeps. A secret is chosen by the pull
// request, so a short one repeated over a large diff could otherwise hold
// millions of them in memory.
const maxMaskSpans = 1 << 20

// Mask returns a copy with every occurrence of each secret replaced by Redacted.
// Empty secrets are ignored. Occurrences are found in the original text and
// overlapping ones are merged first, so the longest match always wins and no
// part of an overlapping secret survives, whatever the order of secrets. Two
// secrets that only touch stay two placeholders. Text with more separate
// occurrences than maxMaskSpans is redacted whole: failing closed reveals
// nothing.
func (u Untrusted) Mask(secrets []Untrusted) Untrusted {
	text := u.Raw()

	var spans []maskSpan

	for _, s := range secrets {
		var ok bool
		if spans, ok = appendSpans(spans, text, s.Raw()); !ok {
			return NewUntrusted(Redacted)
		}
	}

	if len(spans) == 0 {
		return NewUntrusted(text)
	}

	slices.SortFunc(spans, func(a, b maskSpan) int { return cmp.Or(cmp.Compare(a.start, b.start), cmp.Compare(b.end, a.end)) })

	var out strings.Builder

	last := 0
	cur := spans[0]

	flush := func() {
		out.WriteString(text[last:cur.start])
		out.WriteString(Redacted)
		last = cur.end
	}

	for _, sp := range spans[1:] {
		if sp.start < cur.end {
			cur.end = max(cur.end, sp.end)

			continue
		}

		flush()
		cur = sp
	}

	flush()
	out.WriteString(text[last:])

	return NewUntrusted(out.String())
}
