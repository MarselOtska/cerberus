// Package app wires the pipeline: it reads a change, runs the rules, decides
// and reports. cmd/cerberus parses flags and maps the result to an exit code;
// everything between lives here.
package app

import (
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
	"github.com/MarselOtska/cerberus/internal/suppress"
)

// version is empty unless a release build sets it with
// -X github.com/MarselOtska/cerberus/internal/app.version=vX.Y.Z
// (.goreleaser.yaml, ADR 0016).
var version string //nolint:gochecknoglobals // written by the linker only, read by Version

// Version is the version the release build injected; failing that, the
// module version the Go toolchain stamped (go install at a tag, or a
// pseudo-version from the git checkout); failing that, "(devel)" with the
// commit if the build recorded one.
func Version() string {
	info, ok := debug.ReadBuildInfo()

	return versionFrom(version, info, ok)
}

func versionFrom(injected string, info *debug.BuildInfo, ok bool) string {
	if injected != "" {
		return injected
	}

	if !ok || info == nil {
		return "(devel)"
	}

	if v := info.Main.Version; v != "" && v != "(devel)" {
		return v
	}

	var rev, dirty string

	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			rev = s.Value
		case "vcs.modified":
			if s.Value == "true" {
				dirty = "-dirty"
			}
		}
	}

	if rev == "" {
		return "(devel)"
	}

	const shortRev = 12
	if len(rev) > shortRev {
		rev = rev[:shortRev]
	}

	return "(devel) " + rev + dirty
}

// failOnName is the inverse of config.ParseFailOn, for the trace.
func failOnName(s review.Severity) string {
	if s == 0 {
		return "none"
	}

	return s.String()
}

// evaluation is what evaluate decides.
type evaluation struct {
	// findings are the ones no suppression removed; the outcome is theirs.
	findings []review.Finding
	// suppressed are the ones a base-branch suppression removed (ADR 0009).
	// They are not in findings.json: replay derives them again.
	suppressed []suppress.Suppressed
	outcome    decide.Outcome
	// owners is the base branch's CODEOWNERS lookup the override reads in
	// Report. It is built here so the scan records the CODEOWNERS reads and
	// Report's replay serves the same bytes (ADR 0009).
	owners func(review.Untrusted) []string
}

// evaluate is the part of a review that Scan and Replay share, so a replayed
// trace takes exactly the path the scan took. Suppressions apply to the rule
// and scanner findings before the decision; they come from the base branch's
// config and from comments on lines the base already had, read through the
// same trees the rules read, so the trace records those reads.
func evaluate(in rules.Input, scanned []review.Finding, failOn review.Severity, sup []suppress.Entry, withheld []review.Untrusted) evaluation {
	all := append(rules.Run(in), scanned...)

	kept, suppressed := suppress.Apply(all, sup, suppress.Input{Diff: in.Diff, Base: in.Base, Head: in.Head, Withheld: withheld})

	return evaluation{
		findings: kept, suppressed: suppressed, outcome: decide.Decide(kept, failOn), owners: rules.OwnersOf(in.Base),
	}
}

// suppressedNote is the count line the terminal and the check run show. The
// list, with each reason, is only in the summary.
func suppressedNote(n int) []string {
	if n == 0 {
		return nil
	}

	return []string{fmt.Sprintf("Suppressed: %d.", n)}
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
func report(w io.Writer, findings []review.Finding, outcome decide.Outcome, scanned scanners.Report, notes ...string) error {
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

	// Report's notes about the model review are fixed sentences and counts.
	for _, n := range notes {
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
