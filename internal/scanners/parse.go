package scanners

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path"
	"path/filepath"
	"strings"

	"github.com/MarselOtska/cerberus/internal/review"
)

const (
	prefixZizmor     = nameZizmor + "/"
	prefixActionlint = nameActionlint + "/"

	// unknownIdent stands in for a rule name that fails validation. The finding
	// still counts: only its label is not trusted.
	unknownIdent = "unknown"
	maxIdentLen  = 64

	// maxLine is far past any real file and keeps line arithmetic from
	// overflowing.
	maxLine = 1 << 30

	messageZizmor     = "zizmor reported a workflow security issue"
	messageActionlint = "actionlint reported a workflow problem"
)

// zizmorFinding is the part of zizmor's json-v1 format the adapter reads.
type zizmorFinding struct {
	Ident          string `json:"ident"`
	Desc           string `json:"desc"`
	Determinations struct {
		Severity string `json:"severity"`
	} `json:"determinations"`
	Locations []zizmorLocation `json:"locations"`
}

type zizmorLocation struct {
	Symbolic struct {
		Key struct {
			Local *struct {
				VerbatimPath string `json:"verbatim_path"`
			} `json:"Local"`
		} `json:"key"`
		Annotation string `json:"annotation"`
		Kind       string `json:"kind"`
	} `json:"symbolic"`
	Concrete struct {
		Location struct {
			StartPoint struct {
				Row *int `json:"row"`
			} `json:"start_point"`
		} `json:"location"`
	} `json:"concrete"`
}

// actionlintFinding is one element of actionlint's {{json .}} output.
type actionlintFinding struct {
	Message  string `json:"message"`
	Filepath string `json:"filepath"`
	Line     int    `json:"line"`
	Kind     string `json:"kind"`
}

// parseZizmor reads zizmor's report. It keeps findings zizmor marked as ignored:
// the ignore comment is part of the pull request under review.
func parseZizmor(data []byte) ([]review.Finding, error) {
	var raw []zizmorFinding
	if err := decodeArray(data, &raw); err != nil {
		return nil, err
	}

	findings := make([]review.Finding, 0, len(raw))

	for i := range raw {
		f, err := zizmorToFinding(&raw[i])
		if err != nil {
			return nil, err
		}

		findings = append(findings, f)
	}

	return findings, nil
}

func zizmorToFinding(raw *zizmorFinding) (review.Finding, error) {
	severity, ok := zizmorSeverity(raw.Determinations.Severity)
	if !ok {
		return review.Finding{}, fmt.Errorf("severity: %w", ErrMalformedOutput)
	}

	loc, ok := primaryLocation(raw.Locations)
	if !ok {
		return review.Finding{}, fmt.Errorf("location: %w", ErrMalformedOutput)
	}

	row := loc.Concrete.Location.StartPoint.Row
	if row == nil || *row < 0 || *row >= maxLine {
		return review.Finding{}, fmt.Errorf("line: %w", ErrMalformedOutput)
	}

	file, ok := cleanPath(loc.Symbolic.Key.Local.VerbatimPath)
	if !ok {
		return review.Finding{}, fmt.Errorf("path: %w", ErrMalformedOutput)
	}

	return review.Finding{
		RuleID:    prefixZizmor + ident(raw.Ident),
		Severity:  severity,
		Path:      review.NewUntrusted(file),
		Line:      *row + 1,
		Message:   messageZizmor,
		Evidence:  review.NewUntrusted(raw.Desc + ": " + loc.Symbolic.Annotation),
		Reviewers: nil,
	}, nil
}

// zizmorSeverity maps zizmor's scale. "Unknown" means zizmor could not rate the
// issue, which is no reason to rate it low.
func zizmorSeverity(s string) (review.Severity, bool) {
	switch s {
	case "High":
		return review.SeverityHigh, true
	case "Medium", "Unknown":
		return review.SeverityMedium, true
	case "Low", "Informational":
		return review.SeverityLow, true
	default:
		return review.SeverityLow, false
	}
}

func primaryLocation(locations []zizmorLocation) (*zizmorLocation, bool) {
	for i := range locations {
		loc := &locations[i]
		if loc.Symbolic.Kind == "Primary" && loc.Symbolic.Key.Local != nil {
			return loc, true
		}
	}

	return nil, false
}

// parseActionlint reads actionlint's report.
func parseActionlint(data []byte) ([]review.Finding, error) {
	var raw []actionlintFinding
	if err := decodeArray(data, &raw); err != nil {
		return nil, err
	}

	findings := make([]review.Finding, 0, len(raw))

	for _, r := range raw {
		if r.Line < 0 || r.Line > maxLine {
			return nil, fmt.Errorf("line: %w", ErrMalformedOutput)
		}

		file, ok := cleanPath(r.Filepath)
		if !ok {
			return nil, fmt.Errorf("path: %w", ErrMalformedOutput)
		}

		findings = append(findings, review.Finding{
			RuleID:    prefixActionlint + ident(r.Kind),
			Severity:  review.SeverityMedium,
			Path:      review.NewUntrusted(file),
			Line:      r.Line,
			Message:   messageActionlint,
			Evidence:  review.NewUntrusted(r.Message),
			Reviewers: nil,
		})
	}

	return findings, nil
}

// decodeArray decodes a JSON array and nothing else: "null" would decode to an
// empty report, which is how a broken scanner would look clean. The decoder's
// error quotes its input, so it is dropped.
func decodeArray(data []byte, v any) error {
	if !bytes.HasPrefix(bytes.TrimSpace(data), []byte("[")) {
		return fmt.Errorf("not an array: %w", ErrMalformedOutput)
	}

	if err := json.Unmarshal(data, v); err != nil {
		return fmt.Errorf("invalid JSON: %w", ErrMalformedOutput)
	}

	return nil
}

// cleanPath normalizes a reported path, which must stay inside the scanned tree.
func cleanPath(raw string) (string, bool) {
	if raw == "" {
		return "", false
	}

	p := path.Clean(raw)
	if p == "." || !filepath.IsLocal(p) {
		return "", false
	}

	return p, true
}

// ident returns a scanner's rule name if it is plain, and a placeholder if not.
// Rule IDs are printed unescaped, so nothing a scanner echoes may reach one.
func ident(s string) string {
	if isIdent(s) {
		return s
	}

	return unknownIdent
}

func isIdent(s string) bool {
	if s == "" || len(s) > maxIdentLen {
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

// Message returns the fixed message of a scanner rule ID, or "" for any other
// ID. Replay uses it because a message is printed as trusted text, so it cannot
// come from a trace.
func Message(id string) string {
	switch {
	case !ValidRuleID(id):
		return ""
	case strings.HasPrefix(id, prefixZizmor):
		return messageZizmor
	default:
		return messageActionlint
	}
}

// ValidRuleID reports whether id is a rule ID this package can produce.
func ValidRuleID(id string) bool {
	rest, ok := strings.CutPrefix(id, prefixZizmor)
	if !ok {
		rest, ok = strings.CutPrefix(id, prefixActionlint)
	}

	return ok && isIdent(rest)
}
