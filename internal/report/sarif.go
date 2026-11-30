package report

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/MarselOtska/cerberus/internal/render"
	"github.com/MarselOtska/cerberus/internal/review"
)

// SARIF output for GitHub Code Scanning. Written here rather than with
// owenrumney/go-sarif, which the plan named: its v3.3.2 go.mod pulls testify,
// gojsonschema with two 2018 dependencies, google/uuid and yaml into the
// module graph, and Cerberus writes only the dozen fields below (threat T7,
// minimal dependencies). See ADR 0007.

const (
	sarifVersion = "2.1.0"
	sarifSchema  = "https://json.schemastore.org/sarif-2.1.0.json"
	// srcRoot is the uriBaseId Code Scanning resolves against the checkout.
	srcRoot = "%SRCROOT%"
	// fingerprintKey names the partial fingerprint, so Code Scanning matches
	// an alert across pushes instead of opening a new one.
	fingerprintKey = "cerberus/v1"
	toolName       = "Cerberus"
	toolURI        = "https://github.com/MarselOtska/cerberus"
)

type sarifLog struct {
	Version string     `json:"version"`
	Schema  string     `json:"$schema"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version,omitempty"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID                   string         `json:"id"`
	ShortDescription     sarifText      `json:"shortDescription"`
	DefaultConfiguration sarifConfig    `json:"defaultConfiguration"`
	Properties           sarifRuleProps `json:"properties"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifConfig struct {
	Level string `json:"level"`
}

type sarifRuleProps struct {
	// SecuritySeverity is a score from 0.1 to 10 as a string. Code Scanning
	// reads it to label an alert critical, high, medium or low.
	SecuritySeverity string   `json:"security-severity"`
	Tags             []string `json:"tags"`
}

type sarifResult struct {
	RuleID              string             `json:"ruleId"`
	RuleIndex           int                `json:"ruleIndex"`
	Level               string             `json:"level"`
	Message             sarifText          `json:"message"`
	Locations           []sarifLocation    `json:"locations"`
	PartialFingerprints map[string]string  `json:"partialFingerprints"`
	Suppressions        []sarifSuppression `json:"suppressions,omitempty"`
}

// sarifSuppression says a result was suppressed: kind inSource for a
// comment in the file, external for a .cerberus.yaml entry. The reason is
// left out, as no file text goes to the Security tab.
type sarifSuppression struct {
	Kind string `json:"kind"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysical `json:"physicalLocation"`
}

type sarifPhysical struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
	Region           sarifRegion   `json:"region"`
}

type sarifArtifact struct {
	URI       string `json:"uri"`
	URIBaseID string `json:"uriBaseId"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

// WriteSARIF writes findings as a SARIF 2.1.0 log with one run. Each result
// has a location, a partial fingerprint and its rule's security-severity, so
// Code Scanning ranks it right and does not reopen it on every push. Findings
// on PR text, or on a path that is not a relative file path, have no place
// in a file and are left out; the comment and the check run still carry them.
// A finding on the whole file points at line 1. A suppressed finding is a
// result with a suppressions entry, after the others. Fingerprints are taken
// over kept and suppressed findings together (sarifFingerprints), so
// suppressing one of several identical findings leaves the others' numbers
// alone.
//
// No evidence is written: a result's message is Cerberus's own text, escaped,
// so no PR text reaches the Security tab.
func WriteSARIF(w io.Writer, findings []review.Finding, suppressed []Suppressed, version string) error {
	run := sarifRun{
		Tool: sarifTool{Driver: sarifDriver{
			Name: toolName, Version: render.Escape(version, maxFieldRunes), InformationURI: toolURI, Rules: []sarifRule{},
		}},
		Results: []sarifResult{},
	}

	index := map[string]int{}
	all := withSuppressed(findings, suppressed)
	fps := sarifFingerprints(all)

	for n, k := range all {
		uri, ok := sarifURI(k)
		if !ok {
			continue
		}

		id := render.Escape(k.RuleID, maxFieldRunes)

		i, seen := index[id]
		if !seen {
			i = len(run.Tool.Driver.Rules)
			index[id] = i
			run.Tool.Driver.Rules = append(run.Tool.Driver.Rules, sarifRule{
				ID:               id,
				ShortDescription: sarifText{Text: render.Escape(k.Message, maxMessageRunes)},
				Properties:       sarifRuleProps{Tags: tags(k.RuleID)},
			})
		}

		// A rule takes the highest severity of its results.
		r := &run.Tool.Driver.Rules[i]
		if s := securitySeverity(k.Severity); r.Properties.SecuritySeverity == "" || s > r.Properties.SecuritySeverity {
			r.Properties.SecuritySeverity = s
			r.DefaultConfiguration.Level = sarifLevel(k.Severity)
		}

		var sup []sarifSuppression
		if n >= len(findings) {
			sup = []sarifSuppression{{Kind: suppressionKind(suppressed[n-len(findings)].Inline)}}
		}

		run.Results = append(run.Results, sarifResult{
			RuleID:    id,
			RuleIndex: i,
			Level:     sarifLevel(k.Severity),
			Message:   sarifText{Text: render.Escape(k.Message, maxMessageRunes)},
			Locations: []sarifLocation{{PhysicalLocation: sarifPhysical{
				ArtifactLocation: sarifArtifact{URI: uri, URIBaseID: srcRoot},
				Region:           sarifRegion{StartLine: max(k.Line, 1)},
			}}},
			PartialFingerprints: map[string]string{fingerprintKey: fps[n]},
			Suppressions:        sup,
		})
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")

	if err := enc.Encode(sarifLog{Version: sarifVersion, Schema: sarifSchema, Runs: []sarifRun{run}}); err != nil {
		return fmt.Errorf("report: write SARIF: %w", err)
	}

	return nil
}

// withSuppressed is findings followed by the suppressed findings, in the
// order given.
func withSuppressed(findings []review.Finding, suppressed []Suppressed) []review.Finding {
	all := slices.Clone(findings)
	for _, s := range suppressed {
		all = append(all, s.Finding)
	}

	return all
}

// sarifFingerprints fingerprints findings, kept and suppressed together,
// numbering the ones that agree on rule, path and evidence by line, ties in
// the order given. Whether a finding was suppressed does not change its
// place in that order, so one of three identical findings suppressed keeps
// the same three fingerprints on the same three lines. The result is indexed
// like findings.
func sarifFingerprints(findings []review.Finding) []string {
	idx := make([]int, len(findings))
	for i := range idx {
		idx[i] = i
	}

	slices.SortStableFunc(idx, func(a, b int) int { return cmp.Compare(findings[a].Line, findings[b].Line) })

	byLine := make([]review.Finding, len(findings))
	for i, j := range idx {
		byLine[i] = findings[j]
	}

	fps := make([]string, len(findings))
	for i, k := range withFingerprints(byLine) {
		fps[idx[i]] = k.fp
	}

	return fps
}

func suppressionKind(inline bool) string {
	if inline {
		return "inSource"
	}

	return "external"
}

// securitySeverity is the score Code Scanning maps back to the severity:
// over 9.0 critical, 7.0 to 8.9 high, 4.0 to 6.9 medium, below 4.0 low. An
// unknown severity scores as critical, as decide treats it. The scores are
// one digit, a point and one digit, so they compare as strings.
func securitySeverity(s review.Severity) string {
	switch s {
	case review.SeverityLow:
		return "3.0"
	case review.SeverityMedium:
		return "5.5"
	case review.SeverityHigh:
		return "8.0"
	case review.SeverityCritical:
		return "9.5"
	default:
		return "9.5"
	}
}

func sarifLevel(s review.Severity) string {
	switch s {
	case review.SeverityLow:
		return "note"
	case review.SeverityMedium:
		return "warning"
	case review.SeverityHigh, review.SeverityCritical:
		return "error"
	default:
		return "error"
	}
}

// cwes maps a rule ID, or the prefix of a scanner's rule IDs, to the CWE it
// reports. A rule with no clear match carries only the security tag.
var cwes = []struct{ prefix, cwe string }{ //nolint:gochecknoglobals // fixed table
	// Hidden or changed agent instructions are prompt injection.
	{"AGT-", "1427"},
	{"gitleaks/", "798"},
	// Verified model findings (S12). The model only flags; its message is
	// Cerberus's fixed text for the category.
	{"model/prompt-injection", "1427"},
	{"model/agent-instruction", "1427"},
	{"model/secret", "798"},
	// osv-scanner reports malware advisories as MAL- IDs.
	{"osv/MAL-", "506"},
	{"osv/", "1395"},
	{"deps/", "1357"},
	{"zizmor/template-injection", "94"},
	{"zizmor/dangerous-triggers", "829"},
	{"zizmor/unpinned-uses", "829"},
	{"zizmor/excessive-permissions", "250"},
	{"zizmor/artipacked", "522"},
}

// tags are the Code Scanning tags of a rule: security, and its CWE when
// known, longest matching prefix first.
func tags(ruleID string) []string {
	out := []string{"security"}

	for _, c := range cwes {
		if strings.HasPrefix(ruleID, c.prefix) {
			return slices.Concat(out, []string{"external/cwe/cwe-" + c.cwe})
		}
	}

	return out
}
