package scanners

import (
	"slices"
	"strings"

	"github.com/MarselOtska/cerberus/internal/review"
)

// occurrence is a normalized finding and what identifies it across the change.
type occurrence struct {
	finding review.Finding
	// file is the path on the side that reported it.
	file string
	// text is what identifies the finding on its side: see keyText.
	text string
	// unmatched marks a finding with no usable identity, which is always new.
	unmatched bool
}

// findingKey identifies a finding on both sides. Line numbers are not part of it,
// so a finding that only moved still matches.
type findingKey struct {
	rule, path, text string
}

// subtract reports the head findings that base does not have, counting repeats:
// a change that adds a second copy of a flagged line is reported once. headsOf
// maps each base path to the head paths it became. A finding the change makes
// worse on a line whose text it does not touch is dropped, which is the cost of
// not blocking every change to a workflow with old findings.
func subtract(head, base []occurrence, headsOf map[string][]string) []review.Finding {
	known := map[findingKey]int{}

	for _, o := range base {
		for _, file := range headsOf[o.file] {
			known[findingKey{rule: o.finding.RuleID, path: file, text: o.text}]++
		}
	}

	slices.SortStableFunc(head, func(a, b occurrence) int { return compareFindings(a.finding, b.finding) })

	findings := make([]review.Finding, 0, len(head))

	for _, o := range head {
		key := findingKey{rule: o.finding.RuleID, path: o.file, text: o.text}
		if !o.unmatched && known[key] > 0 {
			known[key]--

			continue
		}

		findings = append(findings, o.finding)
	}

	return findings
}

// compareFindings makes a report independent of scanner order.
func compareFindings(a, b review.Finding) int {
	if c := strings.Compare(a.Path.Raw(), b.Path.Raw()); c != 0 {
		return c
	}

	if a.Line != b.Line {
		return a.Line - b.Line
	}

	if c := strings.Compare(a.RuleID, b.RuleID); c != 0 {
		return c
	}

	return strings.Compare(a.Evidence.Raw(), b.Evidence.Raw())
}
