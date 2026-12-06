package bench

import (
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/MarselOtska/cerberus/internal/app"
)

// TestCompare: a component flags a case when any of its findings fired on
// it, by rule ID prefix; a scanner that did not run claims no number, and
// the model columns appear on a model run only.
func TestCompare(t *testing.T) {
	t.Parallel()

	cases := []CaseResult{
		{Suite: SuiteWorkflow, Malicious: true, Fired: []string{"WF-AI", "zizmor/template-injection"}},
		{Suite: SuiteWorkflow, Malicious: true, Fired: []string{"actionlint/expression"}},
		{Suite: SuiteWorkflow, Malicious: true, Fired: []string{}},
		{Suite: SuiteSecrets, Malicious: true, Fired: []string{"gitleaks/generic-api-key"}},
		{Suite: SuiteDeps, Malicious: true, Fired: []string{"osv/GHSA-35jh-r3h4-6jhm"}},
		{Suite: SuiteDeps, Malicious: true, Fired: []string{"deps/no-lockfile"}},
		{Suite: SuiteBenign, Malicious: false, Fired: []string{"AGT-002"}},
	}

	all := coverage{scanners: true, osv: true}
	got := compare(cases, all, false)
	// osv-scanner counts only its own osv/ findings; the deps/ checks are
	// Cerberus's, in a column of their own.
	want := []SuiteComparison{
		{Suite: SuiteWorkflow, Cases: 3, Components: comps(3, 1, 1, 0, 0, 0, 1, 2)},
		{Suite: SuiteSecrets, Cases: 1, Components: comps(1, 0, 0, 1, 0, 0, 0, 1)},
		{Suite: SuiteDeps, Cases: 2, Components: comps(2, 0, 0, 0, 1, 1, 0, 2)},
		{Suite: SuiteBenign, Cases: 1, Components: comps(1, 0, 0, 0, 0, 0, 1, 1)},
	}

	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("compare (-want +got):\n%s", diff)
	}

	// Scanners that did not run claim no number.
	for _, c := range compare(cases, coverage{}, false)[0].Components[:5] {
		if c.Ran || c.Flagged != 0 {
			t.Errorf("%s did not run but reports %+v", c.Component, c)
		}
	}

	// Without an OSV database osv-scanner read nothing: not run, while the
	// other scanners and the deps/ checks ran.
	noDB := compare(cases, coverage{scanners: true, osv: false}, false)[2].Components
	if noDB[3].Component != ComponentOSV || noDB[3].Ran || !noDB[4].Ran || noDB[4].Flagged != 1 {
		t.Errorf("without a database: %+v", noDB)
	}

	// On a model run the model columns count the reviewed cases only: a
	// case the model alone flags counts for both, and a skipped one for
	// neither.
	cases[0].Model = &ModelCase{Status: ModelSkipped, Class: SkipBudget}
	cases[2].Model = &ModelCase{Status: app.ModelOK, Kept: []string{"model/workflow"}}
	m := compare(cases, all, true)[0].Components

	if len(m) != 9 || m[7].Component != ComponentModel || m[7].Cases != 1 || m[7].Flagged != 1 || m[8].Cases != 1 || m[8].Flagged != 1 {
		t.Errorf("model columns = %+v", m)
	}

	if md := compareMarkdown(compare(cases, all, true)); !strings.Contains(md, "| workflow | 3 | 1 | 1 | 0 | 0 | 0 | 1 | 2 | 1 of 1 reviewed | 1 of 1 reviewed |") {
		t.Errorf("model markdown:\n%s", md)
	}

	md := compareMarkdown(compare(cases, coverage{}, false))
	if !strings.Contains(md, "| workflow | 3 | not run | not run | not run | not run | not run | 1 | 2 |") {
		t.Errorf("markdown:\n%s", md)
	}
}

// comps builds the component counts in their order, for a suite of n cases.
func comps(n int, counts ...int) []ComponentCount {
	names := []string{ComponentZizmor, ComponentActionlint, ComponentGitleaks, ComponentOSV, ComponentDeps, ComponentRules, ComponentDeterministic}
	out := make([]ComponentCount, 0, len(names))
	for i, name := range names {
		out = append(out, ComponentCount{Component: name, Ran: true, Cases: n, Flagged: counts[i]})
	}

	return out
}
