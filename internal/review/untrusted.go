// Package review holds the domain types of a review: findings, evidence and
// verdicts. It performs no I/O and imports only an explicit allowlist of pure
// standard-library packages; depguard rule "domain-is-pure" enforces that.
package review

import (
	"fmt"
	"log/slog"
)

// Untrusted is text that came from the pull request: file content, commit
// messages, branch names, PR title and body, and anything a model wrote after
// reading them. An attacker controls every byte of it.
//
// It is an opaque struct, not a string type, so string(u), u+"x", u[i:j] and
// range u do not compile. The only way to the bytes is Raw, which keeps every
// use greppable. A go/analysis analyzer that restricts Raw to the sanitizer
// path lands in S8.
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
