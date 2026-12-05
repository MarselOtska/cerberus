// Package suppress decides which findings a maintainer has suppressed: by an
// entry in the base branch's .cerberus.yaml, or by a cerberus-ignore comment
// over text the base branch already had (ADR 0009).
//
// Nothing a pull request adds can suppress a finding in that pull request.
// The config is read from the base tip only (ADR 0004). An inline comment
// counts only when the diff added neither the comment line nor the finding's
// line, and the base file at the same path already holds the comment with the
// finding's line: the same line for a comment on it, or the comment line
// immediately followed by the finding's line for a comment above it.
// A Critical finding is suppressed only by config, and a model finding never.
//
// The package is pure: it reads files through the Tree it is given, so
// Analyze records the reads in the trace and Report's replay reads the same
// bytes.
package suppress

import (
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Limits on a suppression, each refused when exceeded (threat T8).
const (
	// MaxEntries bounds the suppressions in one .cerberus.yaml.
	MaxEntries = 100
	// MaxRuleBytes bounds a rule ID: the longest prefix, "actionlint/", and
	// a 64-byte name, as scanners.ValidRuleID bounds them.
	MaxRuleBytes = len("actionlint/") + maxNameBytes
	// MaxPathBytes bounds a path or a directory prefix.
	MaxPathBytes = 512
	// MaxReasonRunes bounds a reason, after trimming.
	MaxReasonRunes = 200
)

// Errors of the validators. They name what is wrong, never the text.
var (
	ErrRule    = errors.New("not a rule ID Cerberus emits, or a model rule")
	ErrPath    = errors.New("not a repository-relative file path or directory prefix")
	ErrReason  = errors.New("reason must be 1 to 200 characters on one line, with no control characters")
	ErrEntries = errors.New("more than 100 suppressions")
)

// Source says where a suppression came from.
type Source string

// Sources.
const (
	SourceConfig Source = "config"
	SourceInline Source = "inline"
)

// Entry is one suppression from the base branch's .cerberus.yaml: findings of
// Rule on Path, or under Path when it ends in "/".
type Entry struct {
	Rule   string `json:"rule"`
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

// Validate checks entries as config parsing does, for a list read back from
// a trace. A reason must already be trimmed, as config stores it.
func Validate(entries []Entry) error {
	if len(entries) > MaxEntries {
		return ErrEntries
	}

	for _, e := range entries {
		if err := ValidRule(e.Rule); err != nil {
			return err
		}

		if err := ValidPath(e.Path); err != nil {
			return err
		}

		if err := ValidReason(e.Reason); err != nil || e.Reason != strings.TrimSpace(e.Reason) {
			return ErrReason
		}
	}

	return nil
}

// maxNameBytes bounds the part of a scanner rule ID after its prefix, as
// the scanners' maxIdentLen and maxIDLen do.
const maxNameBytes = 64

// modelPrefix opens the rule ID of a model finding (verify.RuleID). Those
// only advise, so nothing suppresses them.
const modelPrefix = "model/"

// isModel reports whether id is a model finding's rule.
func isModel(id string) bool { return strings.HasPrefix(id, modelPrefix) }

// ValidRule accepts exactly the rule ID shapes Cerberus emits today: AGT-NNN,
// DEP-NNN and WF-AI from internal/rules, and the scanners' deps/, osv/,
// zizmor/, actionlint/ and gitleaks/ IDs as scanners.ValidRuleID accepts
// them. A test in internal/app keeps the two in step. No wildcard and no
// model rule.
func ValidRule(id string) error {
	if id == "" || len(id) > MaxRuleBytes || isModel(id) {
		return ErrRule
	}

	if numbered, ok := numberedRule(id); ok {
		if numbered {
			return nil
		}

		return ErrRule
	}

	if id == "WF-AI" || id == "deps/no-lockfile" || id == "deps/unsupported" {
		return nil
	}

	if rest, ok := strings.CutPrefix(id, "osv/"); ok && validName(rest, isOSV) {
		return nil
	}

	for _, prefix := range []string{"zizmor/", "actionlint/", "gitleaks/"} {
		if rest, ok := strings.CutPrefix(id, prefix); ok && validName(rest, isIdent) {
			return nil
		}
	}

	return ErrRule
}

// numberedRule reads an ID with a rule prefix, AGT- or DEP-: ok is false
// for any other ID, and valid is true when three digits follow the prefix.
func numberedRule(id string) (valid, ok bool) {
	for _, prefix := range []string{"AGT-", "DEP-"} {
		if rest, has := strings.CutPrefix(id, prefix); has {
			return len(rest) == 3 && allBytes(rest, isDigit), true
		}
	}

	return false, false
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func isIdent(c byte) bool { return (c >= 'a' && c <= 'z') || isDigit(c) || c == '-' }

func isOSV(c byte) bool { return isIdent(c) || (c >= 'A' && c <= 'Z') }

func validName(s string, ok func(byte) bool) bool {
	return s != "" && len(s) <= maxNameBytes && allBytes(s, ok)
}

func allBytes(s string, ok func(byte) bool) bool {
	for i := range len(s) {
		if !ok(s[i]) {
			return false
		}
	}

	return true
}

// ValidPath accepts a repository-relative file path, or a directory prefix
// that ends in "/". It refuses the whole repository ("" and "/"), a leading
// "/", an empty, "." or ".." segment, a wildcard, a backslash and any control
// character, so a pr:// pseudo-path cannot be named either.
func ValidPath(p string) error {
	if p == "" || len(p) > MaxPathBytes || !utf8.ValidString(p) || strings.HasPrefix(p, "/") ||
		strings.ContainsAny(p, "*?[\\") {
		return ErrPath
	}

	for _, r := range p {
		if unicode.IsControl(r) {
			return ErrPath
		}
	}

	segs := strings.Split(strings.TrimSuffix(p, "/"), "/")
	for _, s := range segs {
		if s == "" || s == "." || s == ".." {
			return ErrPath
		}
	}

	return nil
}

// ValidReason accepts 1 to MaxReasonRunes runes after trimming, valid UTF-8,
// with no control character, so a reason is one line.
func ValidReason(r string) error {
	t := strings.TrimSpace(r)
	if t == "" || !utf8.ValidString(t) || utf8.RuneCountInString(t) > MaxReasonRunes {
		return ErrReason
	}

	for _, c := range t {
		if unicode.IsControl(c) {
			return ErrReason
		}
	}

	return nil
}

// marker opens an inline suppression.
const marker = "cerberus-ignore"

// ParseInline reads the first cerberus-ignore comment on a line: the marker,
// one or more spaces or tabs, a rule ID as ValidRule accepts it, ":" and a
// reason to the end of the line. A trailing "-->" or "*/" comment closer is
// trimmed from the reason. Anything else is not a suppression: ok is false
// and nothing is reported.
func ParseInline(line string) (rule, reason string, ok bool) {
	i := strings.Index(line, marker)
	if i < 0 {
		return "", "", false
	}

	rest := line[i+len(marker):]

	trimmed := strings.TrimLeft(rest, " \t")
	if len(trimmed) == len(rest) {
		return "", "", false
	}

	rule, reason, found := strings.Cut(trimmed, ":")
	if !found || ValidRule(rule) != nil {
		return "", "", false
	}

	reason = strings.TrimSpace(reason)
	for _, closer := range []string{"-->", "*/"} {
		reason = strings.TrimSpace(strings.TrimSuffix(reason, closer))
	}

	if ValidReason(reason) != nil {
		return "", "", false
	}

	return rule, reason, true
}
