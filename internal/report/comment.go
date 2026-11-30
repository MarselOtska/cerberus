// Package report turns verified findings into what Cerberus posts on a pull
// request: a sticky summary comment, inline review comments, a check run and
// a SARIF log for Code Scanning.
//
// Everything here is pure: it builds bodies and plans, and the GitHub client
// in internal/forge sends them. PR text reaches a body only through
// sanitize.go (threat T3), and every string is escaped for invisible and
// control runes first (threat T10). Cerberus never writes a link, an image,
// HTML other than its own hidden markers, or an @-mention outside a code span.
package report

import (
	"cmp"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/MarselOtska/cerberus/internal/decide"
	"github.com/MarselOtska/cerberus/internal/render"
	"github.com/MarselOtska/cerberus/internal/review"
)

const (
	// summaryMarker opens the sticky summary comment. Only a comment by the
	// Cerberus bot that starts with it is taken for the summary.
	summaryMarker = "<!-- cerberus:summary v1 -->"
	// findingMarkerOpen and markerClose wrap the fingerprint that opens each
	// inline comment.
	findingMarkerOpen = "<!-- cerberus:finding "
	markerClose       = " -->"

	// MaxCommentBytes is GitHub's limit on a comment body, 65536 characters.
	// Counting bytes keeps under it whatever the text.
	MaxCommentBytes = 65536
	// MaxInlineComments bounds the inline comments one run creates. reviewdog
	// posts at most 30 per request after GitHub's abuse detection blocked
	// larger reviews; the summary still lists every finding.
	MaxInlineComments = 30
	// MaxModelInlineComments bounds the inline comments, and the check run
	// annotations, for the model's findings. They come after every rule
	// finding, so a model that floods its output never pushes a rule's
	// finding out of the caps (ADR 0005); the summary still lists them.
	MaxModelInlineComments = 10
	// modelSummaryShare is the share of a summary's bytes the model's
	// sections may take: a quarter.
	modelSummaryShare = 4
	// suppressedSummaryShare is the share of a summary's bytes the list of
	// suppressed findings may take: a quarter, so long paths and reasons
	// never crowd the findings out.
	suppressedSummaryShare = 4
	// modelRulePrefix opens the rule ID of a verified model finding
	// (verify.RuleID). Report may not import verify, so it reads the prefix.
	modelRulePrefix = "model/"

	// Evidence shown per finding.
	maxEvidenceLines = 10
	maxEvidenceRunes = 200
	// maxFieldRunes bounds a rule ID, owner or path in a code span.
	maxFieldRunes = 200
	// maxMessageRunes bounds a finding's message. Messages are Cerberus's
	// own text, well under it; the cap keeps one bad rule from filling a body.
	maxMessageRunes = 1000
	// maxOwners bounds the code owners named per finding.
	maxOwners = 10
)

type markerKind int

const (
	markerNone markerKind = iota
	markerSummary
	markerFinding
)

// keyed is a finding with its fingerprint.
type keyed struct {
	review.Finding

	fp string
}

// withFingerprints fingerprints findings, numbering the ones that agree on
// rule, path and evidence in the order given. sarifFingerprints gives it
// findings by line, kept and suppressed together, and every output takes its
// fingerprints from there.
func withFingerprints(findings []review.Finding) []keyed {
	out := make([]keyed, len(findings))
	seen := make(map[string]int, len(findings))

	for i, f := range findings {
		base := fingerprint(f, 0)
		n := seen[base]
		seen[base] = n + 1

		fp := base
		if n > 0 {
			fp = fingerprint(f, n)
		}

		out[i] = keyed{Finding: f, fp: fp}
	}

	return out
}

// ordered is the order every output shows findings in: the rules' and
// scanners' first, then the model's, each highest severity first, keeping
// the given order within a severity. An unknown severity sorts first, as
// decide treats it.
func ordered(findings []review.Finding) []review.Finding {
	out := slices.Clone(findings)
	slices.SortStableFunc(out, order)

	return out
}

func order(a, b review.Finding) int {
	if c := cmp.Compare(modelRank(a), modelRank(b)); c != 0 {
		return c
	}

	return cmp.Compare(rank(b.Severity), rank(a.Severity))
}

func isModel(f review.Finding) bool { return strings.HasPrefix(f.RuleID, modelRulePrefix) }

func modelRank(f review.Finding) int {
	if isModel(f) {
		return 1
	}

	return 0
}

func rank(s review.Severity) int {
	switch s {
	case review.SeverityLow, review.SeverityMedium, review.SeverityHigh, review.SeverityCritical:
		return int(s)
	default:
		return int(review.SeverityCritical) + 1
	}
}

// Summary is the body of the sticky summary comment: the outcome, a count by
// severity and one section per finding, the rules' first and then the
// model's, each highest severity first. It stays within limit bytes
// (MaxCommentBytes for a comment), leaving out the findings that do not fit
// and saying how many. The model's sections take at most a quarter of limit,
// after the rules' sections, so they never push a rule's finding out. Each note is a paragraph
// under the heading: Cerberus's own text, such as whether the model review
// ran and how many of its findings were dropped, never PR or model text.
//
// suppressed are the findings a base-branch suppression removed. They come
// after the notes as a count and a list of at most maxSuppressedLines, each
// with its rule, place, source and reason in code spans; the check run and
// the terminal show only the count, as a note.
func Summary(findings []review.Finding, suppressed []Suppressed, outcome decide.Outcome, limit int, notes ...string) string {
	return summary(findings, suppressed, outcome, limit, summaryMarker+"\n", notes)
}

// forkNote is the sentence a fork's summary and check run carry. A fork
// controls the workflow of its own run (D1), so the trace the poster checked
// can be forged for the real head commit; the poster can prove which commit a
// result is for, not that the scan really ran.
const forkNote = "This pull request comes from a fork, and its result comes from a run whose workflow the fork could edit, so a pass is shown as neutral."

// ForkSummary is Summary for a pull request from a fork: the same body with
// forkNote under the heading, before any other notes.
func ForkSummary(
	findings []review.Finding, suppressed []Suppressed, outcome decide.Outcome, limit int, notes ...string,
) string {
	return summary(findings, suppressed, outcome, limit, summaryMarker+"\n", slices.Concat([]string{forkNote}, notes))
}

func summary(
	findings []review.Finding, suppressed []Suppressed, outcome decide.Outcome, limit int, head string, notes []string,
) string {
	var b strings.Builder

	b.WriteString(head)
	b.WriteString("## Cerberus: " + outcomeWord(outcome) + "\n\n")

	// The notes are Cerberus's own text, escaped anyway like every line of
	// prose in the body.
	for _, note := range notes {
		if note != "" {
			b.WriteString(mdText(note, 0) + "\n\n")
		}
	}

	b.WriteString(suppressedList(suppressed, limit/suppressedSummaryShare))
	b.WriteString(mdText(counts(findings), 0) + "\n")

	sorted := ordered(findings)
	modelLeft := limit / modelSummaryShare

	for i, f := range sorted {
		sec := "\n" + section(i+1, f)

		left := len(sorted) - i
		over := b.Len()+len(sec)+len(omitted(left-1)) > limit
		if isModel(f) {
			over = over || len(sec) > modelLeft
			modelLeft -= len(sec)
		}

		if over {
			b.WriteString(omitted(left))

			break
		}

		b.WriteString(sec)
	}

	return b.String()
}

// omitted is the note for n findings left out of a body, or "" for none.
func omitted(n int) string {
	switch n {
	case 0:
		return ""
	case 1:
		return "\n1 more finding is not shown here. The check run lists it.\n"
	default:
		return "\n" + strconv.Itoa(n) + " more findings are not shown here. The check run lists them.\n"
	}
}

// section is one finding in the summary: a heading with its number, severity,
// rule and place, the message, the evidence and the code owners.
func section(n int, f review.Finding) string {
	var b strings.Builder

	b.WriteString("### " + strconv.Itoa(n) + ". " + strings.ToUpper(f.Severity.String()) + " " +
		codeSpan(f.RuleID, maxFieldRunes) + " in " + untrustedSpan(f.Path, maxFieldRunes))

	if f.Line > 0 {
		b.WriteString(" line " + strconv.Itoa(f.Line))
	}

	b.WriteString("\n\n" + mdText(f.Message, maxMessageRunes) + "\n")

	if ev := codeBlock(f.Evidence, maxEvidenceLines, maxEvidenceRunes); ev != "" {
		b.WriteString("\n" + ev)
	}

	if owners := ownerSpans(f.Reviewers); owners != "" {
		b.WriteString("\nOwners: " + owners + "\n")
	}

	return b.String()
}

// Suppressed is a finding a suppression on the base branch removed
// (ADR 0009): by a .cerberus.yaml entry, or by a cerberus-ignore comment on a
// line the base already had. Reason is the entry's or the comment's text.
type Suppressed struct {
	Finding review.Finding
	Inline  bool
	Reason  review.Untrusted
}

const (
	// maxSuppressedLines bounds the suppressed findings a summary names.
	maxSuppressedLines = 20
	// maxReasonRunes bounds a suppression's reason as shown; the config and
	// the inline parser already cap it at 200 runes.
	maxReasonRunes = 200
)

// suppressedList is the count of suppressed findings and one line for each
// of the first maxSuppressedLines that fit in budget bytes, or "" for none.
// The lines left out are counted. The lines are one paragraph, which GitHub
// shows line by line; a list would add node kinds the bodies otherwise never
// have. The rule, the path and the reason are code spans: the reason is text
// from the base branch's files, shown like PR text.
func suppressedList(sup []Suppressed, budget int) string {
	if len(sup) == 0 {
		return ""
	}

	var b strings.Builder

	b.WriteString(mdText("Suppressed: "+strconv.Itoa(len(sup))+".", 0) + "\n\n")
	// The paragraph's lines follow; none is blank, so none ends it.

	shown := 0

	for _, s := range sup[:min(len(sup), maxSuppressedLines)] {
		line := suppressedLine(s)

		// The count of the lines left out and the closing blank line stay
		// inside the budget too.
		if b.Len()+len(line)+len(moreSuppressed(len(sup)-shown-1))+1 > budget {
			break
		}

		b.WriteString(line)

		shown++
	}

	b.WriteString(moreSuppressed(len(sup) - shown))
	b.WriteString("\n")

	return b.String()
}

// suppressedLine is one suppressed finding: its rule, place, source and
// reason.
func suppressedLine(s Suppressed) string {
	var b strings.Builder

	b.WriteString(codeSpan(s.Finding.RuleID, maxFieldRunes) + " in " + untrustedSpan(s.Finding.Path, maxFieldRunes))

	if s.Finding.Line > 0 {
		b.WriteString(" line " + strconv.Itoa(s.Finding.Line))
	}

	source := "config"
	if s.Inline {
		source = "inline"
	}

	b.WriteString(", by " + source + ": " + untrustedSpan(s.Reason, maxReasonRunes) + "\n")

	return b.String()
}

// moreSuppressed is the line that counts n suppressed findings left out of
// the list, or "" for none.
func moreSuppressed(n int) string {
	if n == 0 {
		return ""
	}

	return mdText("And "+strconv.Itoa(n)+" more.", 0) + "\n"
}

// ownerSpans lists the code owners as code spans, so naming them never pings
// them, at most maxOwners of them. Asking them to review is a separate API
// call.
func ownerSpans(owners []string) string {
	shown := owners[:min(len(owners), maxOwners)]

	spans := make([]string, 0, len(shown)+1)
	for _, o := range shown {
		spans = append(spans, codeSpan(o, maxFieldRunes))
	}

	if more := len(owners) - len(shown); more > 0 {
		spans = append(spans, "and "+strconv.Itoa(more)+" more")
	}

	return strings.Join(spans, " ")
}

// InlineComment is a review comment on one line of the diff.
type InlineComment struct {
	// Path is the file path, safe to send as is; see apiPath.
	Path string
	// Line is the line in the new version of the file.
	Line int
	// Fingerprint identifies the finding across pushes.
	Fingerprint string
	Body        string
}

// InlineComments is one review comment per finding that sits on a line of a
// file, in the summary's order: the rules' first, then at most
// MaxModelInlineComments of the model's. Findings on the whole file, on PR
// text or on a path that escaping would change are only in the summary.
// PlanComments caps how many are created. The suppressed findings get no
// comment, but they are numbered with the kept ones, as in WriteSARIF, so
// suppressing one of several identical findings leaves the others'
// fingerprints, and so their threads, as they were.
func InlineComments(findings []review.Finding, suppressed []Suppressed) []InlineComment {
	var out []InlineComment

	// Fingerprint as WriteSARIF does, then sort, so a duplicate finding gets
	// the same fingerprint in every output.
	fps := sarifFingerprints(withSuppressed(findings, suppressed))

	keys := make([]keyed, len(findings))
	for i, f := range findings {
		keys[i] = keyed{Finding: f, fp: fps[i]}
	}

	slices.SortStableFunc(keys, func(a, b keyed) int { return order(a.Finding, b.Finding) })

	model := 0

	for _, k := range keys {
		path, ok := apiPath(k.Finding)
		if !ok || k.Line < 1 || (isModel(k.Finding) && model == MaxModelInlineComments) {
			continue
		}

		if isModel(k.Finding) {
			model++
		}

		out = append(out, InlineComment{Path: path, Line: k.Line, Fingerprint: k.fp, Body: inlineBody(k)})
	}

	return out
}

func inlineBody(k keyed) string {
	var b strings.Builder

	b.WriteString(findingMarkerOpen + k.fp + markerClose + "\n")
	b.WriteString("**" + strings.ToUpper(k.Severity.String()) + "** " + codeSpan(k.RuleID, maxFieldRunes) + "\n\n")
	b.WriteString(mdText(k.Message, maxMessageRunes) + "\n")

	if ev := codeBlock(k.Evidence, maxEvidenceLines, maxEvidenceRunes); ev != "" {
		b.WriteString("\n" + ev)
	}

	if owners := ownerSpans(k.Reviewers); owners != "" {
		b.WriteString("\nOwners: " + owners + "\n")
	}

	return b.String()
}

func outcomeWord(o decide.Outcome) string {
	switch o {
	case decide.Pass:
		return "pass"
	case decide.Advise:
		return "advise"
	case decide.Fail:
		return "fail"
	default:
		// An outcome that is none of the three blocks, as decide.Blocks does.
		return "fail"
	}
}

// counts is the finding count by severity, highest first, as the terminal
// summary line words it.
func counts(findings []review.Finding) string {
	if len(findings) == 0 {
		return "No findings."
	}

	order := []review.Severity{review.SeverityCritical, review.SeverityHigh, review.SeverityMedium, review.SeverityLow}
	n := make(map[review.Severity]int, len(order))

	for _, f := range findings {
		n[f.Severity]++
	}

	parts := make([]string, 0, len(order)+1)
	known := 0

	for _, s := range order {
		if n[s] > 0 {
			parts = append(parts, strconv.Itoa(n[s])+" "+s.String())
			known += n[s]
		}
	}

	if other := len(findings) - known; other > 0 {
		parts = append(parts, strconv.Itoa(other)+" unknown")
	}

	noun := " findings: "
	if len(findings) == 1 {
		noun = " finding: "
	}

	return strconv.Itoa(len(findings)) + noun + strings.Join(parts, ", ") + "."
}

// mdText is Cerberus's own text for a Markdown paragraph. Plain prose is
// escaped for invisible runes and has every ASCII punctuation character
// backslash-escaped, which CommonMark allows for any of them. Text that GitHub
// would turn into something else even after that (an @-mention, a bare URL or
// www. link, an email address, an issue or commit reference, a custom
// autolink or an emoji shortcode),
// because it links text after Markdown is parsed, goes in a code span
// instead. Messages are fixed Cerberus text, so this is defence in depth.
func mdText(s string, limit int) string {
	esc := render.Escape(s, limit)
	if !plainProse(esc) {
		return codeSpan(s, limit)
	}

	var b strings.Builder

	for i := range len(esc) {
		c := esc[i]
		if strings.IndexByte(asciiPunct, c) >= 0 {
			b.WriteByte('\\')
		}

		b.WriteByte(c)
	}

	return b.String()
}

const asciiPunct = "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~"

// autolinked matches text GitHub links after parsing: a reference such as
// GH-1, or a custom autolink a repository sets up such as JIRA-12, and a
// word of 7 or more hex digits, which GitHub takes for a commit.
var autolinked = regexp.MustCompile(`[A-Za-z]-[0-9]|\b[0-9A-Fa-f]{7,}\b`) //nolint:gochecknoglobals // compiled once

// plainProse reports whether GitHub would show s as the text it is: no "@",
// "#", "<", backtick, "://", "www.", ":word:" shortcode or autolinked
// reference. It is a denylist of what GitHub turns into something else.
func plainProse(s string) bool {
	if autolinked.MatchString(s) {
		return false
	}

	if strings.ContainsAny(s, "@#<`") {
		return false
	}

	lower := strings.ToLower(s)
	if strings.Contains(lower, "://") || strings.Contains(lower, "www.") {
		return false
	}

	// An emoji shortcode is ":" then a word then ":", with no space.
	for rest := s; ; {
		i := strings.IndexByte(rest, ':')
		if i < 0 {
			return true
		}

		rest = rest[i+1:]

		j := strings.IndexByte(rest, ':')
		if j > 0 && !strings.ContainsAny(rest[:j], " \t") {
			return false
		}
	}
}
