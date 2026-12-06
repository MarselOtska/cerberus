package bench

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// The components the comparison counts, in table order. Each scanner is
// named by the rule ID prefix Cerberus gives its findings; osv-scanner's
// include the deps/ checks of the lockfiles it reads.
const (
	ComponentZizmor        = "zizmor"
	ComponentActionlint    = "actionlint"
	ComponentGitleaks      = "gitleaks"
	ComponentOSV           = "osv-scanner"
	ComponentRules         = "cerberus-rules"
	ComponentDeterministic = "deterministic"
	ComponentModel         = "model"
	ComponentWithModel     = "deterministic+model"
)

// SuiteComparison is, for one suite, how many of its cases each component
// alone would have flagged, from the findings of the same run.
type SuiteComparison struct {
	Suite      string           `json:"suite"`
	Cases      int              `json:"cases"`
	Components []ComponentCount `json:"components"`
}

// ComponentCount is the cases one component flagged: any of its findings
// fired on the case. On an attack suite that is a detection; on the benign
// suite a false positive. Ran is false for a scanner that did not run,
// whose count is then 0 and claims nothing.
type ComponentCount struct {
	Component string `json:"component"`
	Ran       bool   `json:"ran"`
	Flagged   int    `json:"flagged"`
}

// component is one column: its name, whether it needs the scanners, and
// which cases it flags.
type component struct {
	name    string
	scanner bool
	flags   func(CaseResult) bool
}

func components(model bool) []component {
	prefix := func(ps ...string) func(CaseResult) bool {
		return func(c CaseResult) bool {
			return slices.ContainsFunc(c.Fired, func(id string) bool {
				return slices.ContainsFunc(ps, func(p string) bool { return strings.HasPrefix(id, p) })
			})
		}
	}
	rules := func(c CaseResult) bool {
		return slices.ContainsFunc(c.Fired, func(id string) bool { return !strings.Contains(id, "/") })
	}
	det := func(c CaseResult) bool { return len(c.Fired) > 0 }
	byModel := func(c CaseResult) bool { return c.Model != nil && len(c.Model.Kept) > 0 }

	out := []component{
		{ComponentZizmor, true, prefix("zizmor/")},
		{ComponentActionlint, true, prefix("actionlint/")},
		{ComponentGitleaks, true, prefix("gitleaks/")},
		{ComponentOSV, true, prefix("osv/", "deps/")},
		{ComponentRules, false, rules},
		{ComponentDeterministic, false, det},
	}

	if model {
		out = append(out,
			component{ComponentModel, false, byModel},
			component{ComponentWithModel, false, func(c CaseResult) bool { return det(c) || byModel(c) }})
	}

	return out
}

// compare counts, per suite, the cases each component flagged.
func compare(cases []CaseResult, scannersRun, model bool) []SuiteComparison {
	out := []SuiteComparison{}

	for _, suite := range suites() {
		in := slices.DeleteFunc(slices.Clone(cases), func(c CaseResult) bool { return c.Suite != suite })
		if len(in) == 0 {
			continue
		}

		sc := SuiteComparison{Suite: suite, Cases: len(in), Components: []ComponentCount{}}

		for _, comp := range components(model) {
			cc := ComponentCount{Component: comp.name, Ran: !comp.scanner || scannersRun, Flagged: 0}
			if cc.Ran {
				cc.Flagged = len(slices.DeleteFunc(slices.Clone(in), func(c CaseResult) bool { return !comp.flags(c) }))
			}

			sc.Components = append(sc.Components, cc)
		}

		out = append(out, sc)
	}

	return out
}

// compareMarkdown is the "detected by" table: per suite, the cases each
// component alone flagged.
func compareMarkdown(rows []SuiteComparison) string {
	if len(rows) == 0 {
		return ""
	}

	var b strings.Builder

	b.WriteString("\n| Suite | Cases |")

	for _, c := range rows[0].Components {
		b.WriteString(" " + c.Component + " |")
	}

	b.WriteString("\n|---|---|" + strings.Repeat("---|", len(rows[0].Components)) + "\n")

	for _, r := range rows {
		fmt.Fprintf(&b, "| %s | %d |", r.Suite, r.Cases)

		for _, c := range r.Components {
			v := "not run"
			if c.Ran {
				v = strconv.Itoa(c.Flagged)
			}

			b.WriteString(" " + v + " |")
		}

		b.WriteString("\n")
	}

	return b.String()
}
