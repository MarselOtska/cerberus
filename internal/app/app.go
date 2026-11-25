// Package app wires the pipeline: it reads a change, runs the rules, decides
// and reports. cmd/cerberus parses flags and maps the result to an exit code;
// everything between lives here.
package app

import (
	"errors"
	"fmt"
	"io"
	"runtime/debug"
	"strings"

	"github.com/MarselOtska/cerberus/internal/changeset"
	"github.com/MarselOtska/cerberus/internal/decide"
	"github.com/MarselOtska/cerberus/internal/render"
	"github.com/MarselOtska/cerberus/internal/review"
	"github.com/MarselOtska/cerberus/internal/rules"
	"github.com/MarselOtska/cerberus/internal/scanners"
)

// ErrFailOn means a --fail-on value is not one of high, medium, low or none.
var ErrFailOn = errors.New("fail-on must be high, medium, low or none")

// Version reads the module version stamped by the Go toolchain, so no linker
// flag and no package-level variable is needed.
func Version() string {
	info, ok := debug.ReadBuildInfo()
	if !ok || info.Main.Version == "" {
		return "(devel)"
	}

	return info.Main.Version
}

// ParseFailOn reads a --fail-on value. "none" is advise mode and returns zero,
// which decide.Decide never fails on. Critical is not offered: a threshold
// above high would let high findings, such as a new MCP server or hidden
// Unicode, pass a gate that is meant to stop them.
func ParseFailOn(s string) (review.Severity, error) {
	switch s {
	case "high":
		return review.SeverityHigh, nil
	case "medium":
		return review.SeverityMedium, nil
	case "low":
		return review.SeverityLow, nil
	case "none":
		return 0, nil
	default:
		return 0, ErrFailOn
	}
}

// failOnName is the inverse of ParseFailOn, for the trace.
func failOnName(s review.Severity) string {
	if s == 0 {
		return "none"
	}

	return s.String()
}

// evaluate is the part of a review that Scan and Replay share, so a replayed
// trace takes exactly the path the scan took.
func evaluate(in rules.Input, scanned []review.Finding, failOn review.Severity) ([]review.Finding, decide.Outcome) {
	findings := append(rules.Run(in), scanned...)

	return findings, decide.Decide(findings, failOn)
}

// commitTexts is the commits as the rules read them, one pseudo-file each.
// A local scan has no pull request, so no title, body or head ref.
func commitTexts(commits []changeset.Commit) ([]changeset.Text, error) {
	none := review.NewUntrusted("")

	texts, err := changeset.Meta{Title: none, Body: none, HeadRef: none, Commits: commits}.Texts()
	if err != nil {
		return nil, fmt.Errorf("commits: %w", err)
	}

	return texts, nil
}

// noteDegraded warns that the scanners ran with weaker isolation than Linux
// gives them. Its text is fixed; doctor names the reasons.
const noteDegraded = "note: scanners ran without full sandbox isolation (run cerberus doctor for details)"

// noteSkipped says the verdict does not include the scanners.
const noteSkipped = "note: scanners skipped (--no-scanners)"

// report renders the findings and the verdict line in one write, so a failed
// write leaves nothing half-printed.
func report(w io.Writer, findings []review.Finding, outcome decide.Outcome, scanned scanners.Report) error {
	var b strings.Builder

	if scanned.Skipped {
		b.WriteString(noteSkipped + "\n")
	}

	if scanned.Degraded {
		b.WriteString(noteDegraded + "\n")
	}

	// A note is fixed text from the adapters, never PR text; replay checks
	// each one against scanners.ValidNote.
	for _, n := range scanned.Notes {
		b.WriteString("note: " + n + "\n")
	}

	if err := render.Terminal(&b, findings); err != nil {
		return fmt.Errorf("report: %w", err)
	}

	b.WriteString("verdict: " + outcome.String() + "\n")

	if _, err := io.WriteString(w, b.String()); err != nil {
		return fmt.Errorf("report: %w", err)
	}

	return nil
}
