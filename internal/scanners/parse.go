package scanners

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path"
	"path/filepath"
	"strings"

	"github.com/MarselOtska/cerberus/internal/changeset"
	"github.com/MarselOtska/cerberus/internal/review"
	"github.com/MarselOtska/cerberus/internal/scanners/sarif"
)

const (
	prefixZizmor     = nameZizmor + "/"
	prefixActionlint = nameActionlint + "/"

	maxIdentLen = 64

	// maxLine is far past any real file and keeps line arithmetic from
	// overflowing.
	maxLine = 1 << 30

	// propSeverity is where zizmor's SARIF carries its severity; level is a
	// coarser mapping of the same value.
	propSeverity = "zizmor/severity"

	// ruleNotAudited stands for a file zizmor refused to parse. A file nobody
	// audited must not read as a clean one.
	ruleNotAudited    = prefixZizmor + "not-audited"
	messageNotAudited = "zizmor could not parse this file, so it was not audited"

	// ruleDangerousTriggers is flagged on the "on:" line of a block, whatever the
	// block holds, so its key is the trigger name (see keyText), not the line.
	ruleDangerousTriggers = prefixZizmor + "dangerous-triggers"

	// ruleSyntax is the one actionlint rule whose line can fall outside the file:
	// its YAML parser reports line 0 or the end of input.
	ruleSyntax = prefixActionlint + "syntax-check"

	zizmorDocs = "https://docs.zizmor.sh/audits/#"

	workflowDir = ".github/workflows/"
)

// actionlintFinding is one element of actionlint's {{json .}} output. Its message
// quotes the pull request, so it is never read.
type actionlintFinding struct {
	Filepath string `json:"filepath"`
	Line     int    `json:"line"`
	Kind     string `json:"kind"`
}

// source is one materialized file, as the findings about it need it.
type source struct {
	// lines holds the file split on LF, the only break zizmor counts.
	lines []string
	// yamlLines holds it split on every break actionlint's YAML parser counts.
	yamlLines []string
	// sum identifies the content exactly.
	sum string
}

func newSource(content string) source {
	sum := sha256.Sum256([]byte(content))

	return source{
		lines:     strings.Split(content, "\n"),
		yamlLines: splitYAMLLines(content),
		sum:       hex.EncodeToString(sum[:]),
	}
}

// splitYAMLLines splits on the YAML 1.1 line breaks. CRLF comes first so that it
// counts once.
func splitYAMLLines(content string) []string {
	breaks := strings.NewReplacer("\r\n", "\n", "\r", "\n", "\u0085", "\n", "\u2028", "\n", "\u2029", "\n")

	return strings.Split(breaks.Replace(content), "\n")
}

// parseZizmor reads zizmor's SARIF. A rule ID or severity it cannot read is an
// error, because rule IDs are printed as trusted text and a missing severity
// means the format changed.
func parseZizmor(data []byte) ([]sarif.Result, error) {
	results, err := sarif.Decode(data)
	if err != nil {
		return nil, fmt.Errorf("sarif: %w", ErrMalformedOutput)
	}

	for _, r := range results {
		audit, ok := strings.CutPrefix(r.RuleID, prefixZizmor)
		if !ok || !isIdent(audit) {
			return nil, fmt.Errorf("rule: %w", ErrMalformedOutput)
		}

		if _, ok := r.Properties[propSeverity]; !ok {
			return nil, fmt.Errorf("severity: %w", ErrMalformedOutput)
		}
	}

	return results, nil
}

// zizmorSeverity maps zizmor's scale. Confidence plays no part, and anything but
// high or medium is Low.
func zizmorSeverity(s string) review.Severity {
	switch strings.ToLower(s) {
	case "high":
		return review.SeverityHigh
	case "medium":
		return review.SeverityMedium
	default:
		return review.SeverityLow
	}
}

// parseActionlint converts actionlint's report to the same type as zizmor's, so
// that both normalize through one path.
func parseActionlint(data []byte) ([]sarif.Result, error) {
	var raw []actionlintFinding
	if err := decodeArray(data, &raw); err != nil {
		return nil, err
	}

	results := make([]sarif.Result, 0, len(raw))

	for _, r := range raw {
		if !isIdent(r.Kind) {
			return nil, fmt.Errorf("rule: %w", ErrMalformedOutput)
		}

		if r.Line < 0 || r.Line > maxLine {
			return nil, fmt.Errorf("line: %w", ErrMalformedOutput)
		}

		results = append(results, sarif.Result{
			RuleID:     prefixActionlint + r.Kind,
			Level:      "warning",
			Properties: nil,
			URI:        r.Filepath,
			StartLine:  r.Line,
			Annotation: "",
		})
	}

	return results, nil
}

// notAudited is the result for a file zizmor could not parse.
func notAudited(file string) sarif.Result {
	return sarif.Result{RuleID: ruleNotAudited, Level: "error", Properties: nil, URI: file, StartLine: 1, Annotation: ""}
}

// severityOf rates a result. A workflow nobody audited fails the gate; an action
// file elsewhere may be a fixture that only shares the name, so it stays visible
// without blocking.
func severityOf(r sarif.Result, file string) review.Severity {
	switch {
	case r.RuleID == ruleNotAudited && strings.HasPrefix(strings.ToLower(file), workflowDir):
		return review.SeverityHigh
	case r.RuleID == ruleNotAudited, strings.HasPrefix(r.RuleID, prefixActionlint):
		return review.SeverityMedium
	default:
		return zizmorSeverity(r.Properties[propSeverity])
	}
}

// normalize turns a result into a finding about a materialized file. The path and
// the evidence come from the file itself, never from the scanner's text.
func normalize(r sarif.Result, files map[string]source) (occurrence, error) {
	file, ok := cleanPath(r.URI)
	if !ok {
		return occurrence{}, fmt.Errorf("path: %w", ErrMalformedOutput)
	}

	src, ok := files[file]
	if !ok {
		return occurrence{}, fmt.Errorf("path outside the scan: %w", ErrMalformedOutput)
	}

	lines := src.lines
	if strings.HasPrefix(r.RuleID, prefixActionlint) {
		lines = src.yamlLines
	}

	line := r.StartLine
	if r.RuleID == ruleSyntax {
		line = min(max(line, 1), len(lines))
	}

	if line < 1 || line > len(lines) {
		return occurrence{}, fmt.Errorf("line: %w", ErrMalformedOutput)
	}

	text := strings.TrimSpace(lines[line-1])
	key, matchable := keyText(r, src.sum, text)

	return occurrence{
		finding: review.Finding{
			RuleID:    r.RuleID,
			Severity:  severityOf(r, file),
			Path:      review.NewUntrusted(file),
			Line:      line,
			Message:   Message(r.RuleID),
			Evidence:  review.NewUntrusted(text),
			Reviewers: nil,
		},
		file:      file,
		text:      key,
		unmatched: !matchable,
	}, nil
}

// keyText is what identifies a finding across the change, usually the flagged
// line. A file that does not parse has no meaningful line, so it matches only
// identical content: new bytes that still do not parse may hide anything. The
// source of a dangerous trigger says nothing reliable about it: an alias hides the
// trigger behind an unchanged line, and a block of triggers changes around one that
// stayed. Its name is the key. The second result is false for a finding that nothing
// on the other side may match.
func keyText(r sarif.Result, sum, line string) (string, bool) {
	switch r.RuleID {
	case ruleNotAudited:
		return sum, true
	case ruleDangerousTriggers:
		return dangerousTrigger(r.Annotation)
	default:
		return line, true
	}
}

// dangerousTrigger names the trigger of a zizmor annotation. The names are this
// package's own constants, so no scanner text is kept. These are the only two
// annotations zizmor 1.29.0 writes for the audit.
func dangerousTrigger(annotation string) (string, bool) {
	switch annotation {
	case "pull_request_target is almost always used insecurely":
		return "pull_request_target", true
	case "workflow_run is almost always used insecurely":
		return "workflow_run", true
	default:
		return "", false
	}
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
// A SARIF URI from zizmor is the literal path, not percent-encoded, so it is not
// decoded.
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
// ID. It is built only from the validated ID. Replay uses it because a message is
// printed as trusted text, so it cannot come from a trace.
func Message(id string) string {
	if !ValidRuleID(id) {
		return ""
	}

	switch id {
	case ruleNotAudited:
		return messageNotAudited
	case RuleNotScanned:
		return messageNotScanned
	case ruleNoLockfile:
		return messageNoLockfile
	case ruleUnsupported:
		return messageUnsupported
	}

	if rule, ok := strings.CutPrefix(id, prefixGitleaks); ok {
		return "gitleaks rule " + rule + " matched a secret"
	}

	if advisory, ok := strings.CutPrefix(id, prefixOSV); ok {
		return "osv-scanner: a dependency the change adds has advisory " + advisory + ", see " + osvDocs + advisory
	}

	if audit, ok := strings.CutPrefix(id, prefixZizmor); ok {
		return "zizmor audit " + audit + ", see " + zizmorDocs + audit
	}

	return "actionlint " + strings.TrimPrefix(id, prefixActionlint) + " check"
}

// ValidFinding reports whether a finding read back from a trace is one the
// adapters could have written: a line inside some file, a path that stays in the
// scanned tree, and the severity the adapters assign where that severity is fixed.
// zizmor rates its other audits itself, so any severity stands for those.
func ValidFinding(ruleID, file string, line int, severity review.Severity) bool {
	if !ValidRuleID(ruleID) || line < 0 || line > maxLine {
		return false
	}

	if strings.HasPrefix(ruleID, prefixGitleaks) {
		return validLeak(file, severity)
	}

	if strings.HasPrefix(ruleID, prefixDeps) {
		return validUnchecked(ruleID, file, line, severity)
	}

	if advisory, ok := strings.CutPrefix(ruleID, prefixOSV); ok {
		_, lockfile := lockfileOf(file)

		return line == 0 && file != "." && isSafePath(file) && lockfile && severity == osvSeverity(advisory)
	}

	if line < 1 || file == "." || !isSafePath(file) {
		return false
	}

	if ruleID == ruleNotAudited || strings.HasPrefix(ruleID, prefixActionlint) {
		return severity == severityOf(sarif.Result{RuleID: ruleID, Level: "", Properties: nil, URI: file, StartLine: line, Annotation: ""}, file)
	}

	return severity == review.SeverityHigh || severity == review.SeverityMedium || severity == review.SeverityLow
}

// validLeak checks a gitleaks finding, which may be about pull request text and
// has line 0 when its rule matched only the file name.
func validLeak(file string, severity review.Severity) bool {
	if !changeset.ValidPseudo(file) && (file == "." || !isSafePath(file)) {
		return false
	}

	// A file gitleaks could not read is as severe as a leak, so every gitleaks
	// finding is High.
	return severity == review.SeverityHigh
}

// ValidRuleID reports whether id is a rule ID this package can produce.
func ValidRuleID(id string) bool {
	if id == ruleNoLockfile || id == ruleUnsupported {
		return true
	}

	if advisory, ok := strings.CutPrefix(id, prefixOSV); ok {
		return validOSVID(advisory)
	}

	for _, prefix := range []string{prefixZizmor, prefixActionlint, prefixGitleaks} {
		if rest, ok := strings.CutPrefix(id, prefix); ok {
			return isIdent(rest)
		}
	}

	return false
}
