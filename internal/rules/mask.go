package rules

import (
	"encoding/json"
	"strings"

	"github.com/MarselOtska/cerberus/internal/review"
)

// maskFindings hides the secrets in the evidence of every finding of fs, so
// a rule that returns its findings through it cannot quote a secret on any
// path. known are literal secrets the rule read from the file, hidden
// wherever they appear.
func maskFindings(fs []review.Finding, known map[string]bool) []review.Finding {
	for i := range fs {
		fs[i].Evidence = maskEvidence(fs[i].Evidence, known)
	}

	return fs
}

// maskEvidence hides every secret in ev. Each line is read as a list of JSON
// strings, decoded, and as a list of words with \/ read as /, both on the
// line as written and with JSONC comments blanked, so a quote in a comment
// cannot shift which text is a string. A string or word written with an
// escape is hidden whole when its decoded form holds a secret, since no part
// of the text as written may match it; one with no escape has only its
// secrets hidden. The work is linear in the evidence.
func maskEvidence(ev review.Untrusted, known map[string]bool) review.Untrusted {
	var hide []review.Untrusted

	for _, line := range strings.Split(ev.Raw(), "\n") {
		for _, text := range []string{line, string(stripJSONC([]byte(line)))} {
			hide = append(hide, unitSecrets(jsonUnits(text), known)...)
			hide = append(hide, unitSecrets(wordUnits(text), known)...)
		}
	}

	return ev.Mask(hide)
}

// unit is a JSON string or a word as written on a line and as decoded.
type unit struct {
	raw, val string
}

// jsonUnits are the double-quoted strings of a line, each decoded as JSON;
// one that does not decode is read with \/ as /.
func jsonUnits(line string) []unit {
	var out []unit

	for _, raw := range jsonStrings(line) {
		var v string
		if json.Unmarshal([]byte(`"`+raw+`"`), &v) != nil {
			v = strings.ReplaceAll(raw, `\/`, "/")
		}

		out = append(out, unit{raw: raw, val: v})
	}

	return out
}

// wordUnits are the words of a line split at spaces and quotes, each read
// with \/ as /.
func wordUnits(line string) []unit {
	var out []unit

	for _, w := range strings.FieldsFunc(line, urlSep) {
		out = append(out, unit{raw: w, val: strings.ReplaceAll(w, `\/`, "/")})
	}

	return out
}

// unitSecrets are the texts to hide in units: for each unit whose value
// holds a secret, the whole unit when it was written with an escape, else
// each secret. A unit that follows a credential-named flag or key
// (--password, API_KEY, X-Api-Key:) is a secret when it looks like one for
// that name.
func unitSecrets(units []unit, known map[string]bool) []review.Untrusted {
	var hide []review.Untrusted

	for i, u := range units {
		found := valueSecrets(u.val, known)

		if i > 0 {
			name := strings.TrimRight(strings.TrimLeft(units[i-1].val, "-"), ":")
			if credentialKey(name) && literalSecret(name, u.val) {
				found = append(found, u.val)
			}
		}

		switch {
		case len(found) == 0:
		case u.raw != u.val:
			hide = append(hide, review.NewUntrusted(u.raw))
		default:
			for _, s := range found {
				hide = append(hide, review.NewUntrusted(s))
			}
		}
	}

	return hide
}

// valueSecrets are the secrets in a decoded value: the value itself or a
// part between separators that is a known secret or has a token's shape, a
// URL's password and query secrets, whole, and the value of a name=value
// pair whose name names a credential.
func valueSecrets(v string, known map[string]bool) []string {
	var out []string

	if known[v] || literalSecret("", v) {
		out = append(out, v)
	}

	for _, part := range strings.FieldsFunc(v, valueSep) {
		if known[part] || literalSecret("", part) {
			out = append(out, part)
		}
	}

	for _, word := range strings.FieldsFunc(v, urlSep) {
		out = append(out, querySecrets(word)...)
	}

	return append(out, pairSecrets(v)...)
}

// pairSecrets are the values of name=value pairs in s (a URL query, a
// --flag=value, an env assignment) that are literal secrets for their name.
func pairSecrets(s string) []string {
	var out []string

	for _, piece := range strings.FieldsFunc(s, pairSep) {
		k, v, ok := strings.Cut(piece, "=")
		if ok && literalSecret(unescape(strings.TrimLeft(k, "-")), v) {
			out = append(out, v)
		}
	}

	return out
}

// urlSep splits a line into the words a URL may be: a URL holds no space or
// quote.
func urlSep(r rune) bool {
	return strings.ContainsRune(" \t\"'`<>", r)
}

// pairSep splits a line into name=value pairs.
func pairSep(r rune) bool {
	return strings.ContainsRune(",;&?# \t\"'", r)
}

// valueSep splits a string into the values it may carry: flag=value,
// key:value, a query, a URL's user:password@, a list or words; a quote ends
// a value on a raw line.
func valueSep(r rune) bool {
	return strings.ContainsRune("=:@,;&? \t\"", r)
}

// jsonStrings are the contents, as written, of the double-quoted strings in
// a line, comments included; an unterminated string ends the scan.
func jsonStrings(line string) []string {
	var out []string

	for i := 0; i < len(line); i++ {
		if line[i] != '"' {
			continue
		}

		j := i + 1
		for j < len(line) && line[j] != '"' {
			if line[j] == '\\' {
				j++
			}

			j++
		}

		if j >= len(line) {
			break
		}

		if j > i+1 {
			out = append(out, line[i+1:j])
		}

		i = j
	}

	return out
}
