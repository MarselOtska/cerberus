// Package gitleaks reads the JSON report gitleaks 8.30.1 writes for "gitleaks
// dir". Every field is known, so an unknown one means the format changed, and the
// report is rejected rather than read as "no leaks" (decision D6).
package gitleaks

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"

	"github.com/MarselOtska/cerberus/internal/review"
)

const (
	// MaxInput is the largest report Decode reads.
	MaxInput = 32 << 20

	// maxLine is far past any real file and keeps line arithmetic from
	// overflowing.
	maxLine = 1 << 30

	maxRuleLen = 64
)

// ErrMalformed means a report is not the JSON this package reads. It is fixed
// text: a report quotes the secrets it found, so no error repeats one.
var ErrMalformed = errors.New("gitleaks: malformed report")

// Leak is one finding. A rule that matches only a file's name, such as a key
// store's extension, has no line and no secret: StartLine and EndLine are 0 and
// Secret is empty.
type Leak struct {
	RuleID string
	// File is the path exactly as gitleaks wrote it, relative to its working
	// directory.
	File string
	// StartLine and EndLine count from 1 and bound the lines the secret spans.
	StartLine, EndLine int
	// StartColumn and EndColumn bound the match on its lines, as gitleaks
	// counts them.
	StartColumn, EndColumn int
	// Secret is the matched value. It stays in memory only to mask it.
	Secret review.Untrusted
	// Decoded means gitleaks decoded the text it matched, so Secret is not
	// what the file holds: the columns name the encoded form.
	Decoded bool
}

// report is one element of the report, with every field gitleaks writes. Fields
// that describe a commit must be empty: Cerberus runs "dir", never "git".
type report struct {
	RuleID      *string  `json:"RuleID"`
	Description string   `json:"Description"`
	StartLine   int      `json:"StartLine"`
	EndLine     int      `json:"EndLine"`
	StartColumn int      `json:"StartColumn"`
	EndColumn   int      `json:"EndColumn"`
	Match       string   `json:"Match"`
	Secret      string   `json:"Secret"`
	File        string   `json:"File"`
	SymlinkFile string   `json:"SymlinkFile"`
	Commit      string   `json:"Commit"`
	Entropy     float64  `json:"Entropy"`
	Author      string   `json:"Author"`
	Email       string   `json:"Email"`
	Date        string   `json:"Date"`
	Message     string   `json:"Message"`
	Tags        []string `json:"Tags"`
	Fingerprint string   `json:"Fingerprint"`
}

// Decode reads a report. "null", an object, trailing data, an unknown field, a
// commit field or a position out of range is ErrMalformed.
func Decode(data []byte) ([]Leak, error) {
	if len(data) > MaxInput || !bytes.HasPrefix(bytes.TrimSpace(data), []byte("[")) {
		return nil, ErrMalformed
	}

	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()

	var raw []*report
	if err := dec.Decode(&raw); err != nil {
		return nil, ErrMalformed
	}

	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, ErrMalformed
	}

	leaks := make([]Leak, 0, len(raw))

	for _, r := range raw {
		if r == nil || !valid(r) {
			return nil, ErrMalformed
		}

		leaks = append(leaks, Leak{
			RuleID:      *r.RuleID,
			File:        r.File,
			StartLine:   r.StartLine,
			EndLine:     r.EndLine,
			StartColumn: r.StartColumn,
			EndColumn:   r.EndColumn,
			Secret:      review.NewUntrusted(r.Secret),
			Decoded:     decoded(r.Tags),
		})
	}

	return leaks, nil
}

func valid(r *report) bool {
	if r.RuleID == nil || !validRule(*r.RuleID) || r.File == "" {
		return false
	}

	if r.Commit != "" || r.Author != "" || r.Email != "" || r.Date != "" || r.Message != "" || r.SymlinkFile != "" {
		return false
	}

	if r.StartColumn < 0 || r.StartColumn > maxLine || r.EndColumn < 0 || r.EndColumn > maxLine {
		return false
	}

	pathRule := r.StartLine == 0 && r.EndLine == 0 && r.Secret == ""
	lineRule := r.StartLine >= 1 && r.StartLine <= r.EndLine && r.EndLine <= maxLine && r.Secret != ""

	return pathRule || lineRule
}

// decoded reports the tag gitleaks gives a secret it found by decoding text,
// such as "decoded:base64".
func decoded(tags []string) bool {
	for _, t := range tags {
		if strings.HasPrefix(t, "decoded:") {
			return true
		}
	}

	return false
}

// validRule accepts the rule IDs of gitleaks' default config: lower-case ASCII,
// digits and dashes. Rule IDs are printed as trusted text.
func validRule(s string) bool {
	if s == "" || len(s) > maxRuleLen {
		return false
	}

	for i := range len(s) {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}

	return true
}
