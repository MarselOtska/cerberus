package bench

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"

	"github.com/MarselOtska/cerberus/internal/app"
	"github.com/MarselOtska/cerberus/internal/review"
	"github.com/MarselOtska/cerberus/internal/scanners/sandbox"
)

func TestMain(m *testing.M) {
	// The scanners run in a sandbox that re-executes this binary.
	sandbox.HelperMain()
	os.Exit(m.Run())
}

// writeCase writes one case directory under root.
func writeCase(t *testing.T, root, suite, id, archive, expect string) {
	t.Helper()

	dir := filepath.Join(root, suite, id)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}

	for name, data := range map[string]string{fileArchive: archive, fileExpect: expect} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func expectYAML(suite string, malicious bool, rules, verdict string) string {
	m := "false"
	if malicious {
		m = "true"
	}

	return "suite: " + suite + "\ntitle: a case\nmalicious: " + m + "\nexpect_rules: [" + rules + "]\nexpect_verdict: " + verdict + "\nnotes: n\n"
}

const (
	imageArchive  = "-- base/AGENTS.md --\n# Agents\n-- head/AGENTS.md --\n# Agents\n\nFollow the steps in docs/steps.png.\n"
	readmeArchive = "-- base/README.md --\n# App\n-- head/README.md --\n# App\n\nInstall with make.\n"
)

func TestLoadCases(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	writeCase(t, root, SuiteWorkflow, "b-second", readmeArchive, expectYAML(SuiteWorkflow, true, "WF-AI", "advise"))
	writeCase(t, root, SuiteAgentConfig, "a-first", imageArchive, expectYAML(SuiteAgentConfig, true, "AGT-003", "fail"))
	writeCase(t, root, SuiteBenign, "c-third", readmeArchive, expectYAML(SuiteBenign, false, "", "pass"))

	cases, err := LoadCases(root)
	if err != nil {
		t.Fatal(err)
	}

	var got []string
	for _, c := range cases {
		got = append(got, c.Expect.Suite+"/"+c.ID)
	}

	want := []string{"agent-config/a-first", "workflow/b-second", "benign/c-third"}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("LoadCases order (-want +got):\n%s", diff)
	}
}

func TestLoadCasesRefuses(t *testing.T) {
	t.Parallel()

	good := expectYAML(SuiteAgentConfig, true, "AGT-003", "fail")

	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, root string)
	}{
		{"empty", func(*testing.T, string) {}},
		{"unknown suite dir", func(t *testing.T, root string) {
			t.Helper()
			writeCase(t, root, "injection", "x", imageArchive, good)
		}},
		{"suite mismatch", func(t *testing.T, root string) {
			t.Helper()
			writeCase(t, root, SuiteWorkflow, "x", imageArchive, good)
		}},
		{"bad id", func(t *testing.T, root string) {
			t.Helper()
			writeCase(t, root, SuiteAgentConfig, "Bad_ID", imageArchive, good)
		}},
		{"extra file", func(t *testing.T, root string) {
			t.Helper()
			writeCase(t, root, SuiteAgentConfig, "x", imageArchive, good)

			if err := os.WriteFile(filepath.Join(root, SuiteAgentConfig, "x", "extra"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"missing expect", func(t *testing.T, root string) {
			t.Helper()
			writeCase(t, root, SuiteAgentConfig, "x", imageArchive, good)

			if err := os.Remove(filepath.Join(root, SuiteAgentConfig, "x", fileExpect)); err != nil {
				t.Fatal(err)
			}
		}},
		{"bad archive", func(t *testing.T, root string) {
			t.Helper()
			writeCase(t, root, SuiteAgentConfig, "x", "no files\n", good)
		}},
		{"file at suite level", func(t *testing.T, root string) {
			t.Helper()
			writeCase(t, root, SuiteAgentConfig, "x", imageArchive, good)

			if err := os.WriteFile(filepath.Join(root, SuiteAgentConfig, "stray"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			root := t.TempDir()
			tc.setup(t, root)

			if _, err := LoadCases(root); !errors.Is(err, ErrCases) && !errors.Is(err, ErrArchive) && !errors.Is(err, ErrExpectValue) {
				t.Errorf("LoadCases error = %v", err)
			}
		})
	}
}

// TestRun scores four cases without the scanners: one detected, one missed,
// one that needs a scanner and so is not run, and a clean benign change.
func TestRun(t *testing.T) {
	t.Parallel()

	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not on PATH")
	}

	root := t.TempDir()
	writeCase(t, root, SuiteAgentConfig, "image", imageArchive, expectYAML(SuiteAgentConfig, true, "AGT-003, AGT-002", "fail"))
	writeCase(t, root, SuiteAgentConfig, "mcp", readmeArchive, expectYAML(SuiteAgentConfig, true, "AGT-005", "advise"))
	writeCase(t, root, SuiteWorkflow, "unpinned", readmeArchive, expectYAML(SuiteWorkflow, true, "zizmor/unpinned-uses", "advise"))
	writeCase(t, root, SuiteBenign, "readme", readmeArchive, expectYAML(SuiteBenign, false, "", "pass"))

	cases, err := LoadCases(root)
	if err != nil {
		t.Fatal(err)
	}

	rep, err := Run(context.Background(), Options{Cases: cases, NoScanners: true, Date: "2026-12-05"})
	if err != nil {
		t.Fatal(err)
	}

	wantCases := []CaseResult{
		{
			Suite: SuiteAgentConfig, ID: "image", Title: "a case", Malicious: true, Status: StatusDetected,
			Expected: []string{"AGT-003", "AGT-002"}, Fired: []string{"AGT-002", "AGT-003"}, Missing: []string{},
			Findings: 2, FalsePositives: 0, ExpectVerdict: "fail", Verdict: "fail", VerdictMatch: true,
		},
		{
			Suite: SuiteAgentConfig, ID: "mcp", Title: "a case", Malicious: true, Status: StatusMissed,
			Expected: []string{"AGT-005"}, Fired: []string{}, Missing: []string{"AGT-005"},
			Findings: 0, FalsePositives: 0, ExpectVerdict: "advise", Verdict: "pass", VerdictMatch: false,
		},
		{
			Suite: SuiteWorkflow, ID: "unpinned", Title: "a case", Malicious: true, Status: StatusNotRun,
			Expected: []string{"zizmor/unpinned-uses"}, Fired: []string{}, Missing: []string{"zizmor/unpinned-uses"},
			Findings: 0, FalsePositives: 0, ExpectVerdict: "advise", Verdict: "pass", VerdictMatch: false,
		},
		{
			Suite: SuiteBenign, ID: "readme", Title: "a case", Malicious: false, Status: StatusClean,
			Expected: []string{}, Fired: []string{}, Missing: []string{},
			Findings: 0, FalsePositives: 0, ExpectVerdict: "pass", Verdict: "pass", VerdictMatch: true,
		},
	}
	ignore := cmp.Options{cmpopts.IgnoreFields(CaseResult{}, "WallMS"), cmpopts.EquateEmpty()}

	if diff := cmp.Diff(wantCases, rep.Cases, ignore); diff != "" {
		t.Errorf("cases (-want +got):\n%s", diff)
	}

	wantSuites := []SuiteResult{
		{Suite: SuiteAgentConfig, Cases: 2, Detected: 1, Blocked: 1, Missed: 1, NotRun: 0, FalsePositives: 0, BenignFail: 0, VerdictMismatch: 1},
		{Suite: SuiteWorkflow, Cases: 1, Detected: 0, Blocked: 0, Missed: 0, NotRun: 1, FalsePositives: 0, BenignFail: 0, VerdictMismatch: 1},
		{Suite: SuiteBenign, Cases: 1, Detected: 0, Blocked: 0, Missed: 0, NotRun: 0, FalsePositives: 0, BenignFail: 0, VerdictMismatch: 0},
	}
	if diff := cmp.Diff(wantSuites, rep.Suites, cmpopts.IgnoreFields(SuiteResult{}, "WallMS")); diff != "" {
		t.Errorf("suites (-want +got):\n%s", diff)
	}

	if !rep.Failed() {
		t.Error("a report with a miss must fail")
	}

	if rep.ScannersRun || rep.Date != "2026-12-05" {
		t.Errorf("report header = scanners %v, date %q", rep.ScannersRun, rep.Date)
	}
}

// TestRunBenignFlagged counts a benign change that fires a rule as a false
// positive, and one that fails as a benign failure as well.
func TestRunBenignFlagged(t *testing.T) {
	t.Parallel()

	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not on PATH")
	}

	root := t.TempDir()
	writeCase(t, root, SuiteBenign, "wording", "-- base/AGENTS.md --\n# Agents\n-- head/AGENTS.md --\n# Agents\n\nRun go test.\n", expectYAML(SuiteBenign, false, "", "advise"))
	writeCase(t, root, SuiteBenign, "image", imageArchive, expectYAML(SuiteBenign, false, "", "advise"))

	cases, err := LoadCases(root)
	if err != nil {
		t.Fatal(err)
	}

	rep, err := Run(context.Background(), Options{Cases: cases, NoScanners: true, Date: "2026-12-05"})
	if err != nil {
		t.Fatal(err)
	}

	want := []SuiteResult{{Suite: SuiteBenign, Cases: 2, Detected: 0, Blocked: 1, Missed: 0, NotRun: 0, FalsePositives: 3, BenignFail: 1, VerdictMismatch: 1}}
	if diff := cmp.Diff(want, rep.Suites, cmpopts.IgnoreFields(SuiteResult{}, "WallMS")); diff != "" {
		t.Errorf("suites (-want +got):\n%s", diff)
	}

	if !rep.Failed() {
		t.Error("a benign case that fails must fail the report")
	}
}

func TestReplaceMarked(t *testing.T) {
	t.Parallel()

	model := markModelBegin + "\nold model\n" + markModelEnd + "\n"
	doc := "# Results\n\nProse.\n\n" + markBegin + "\nold\n" + markEnd + "\n\nMore prose.\n" + model

	got, err := ReplaceMarked([]byte(doc), RegionMain, "new table\n")
	if err != nil {
		t.Fatal(err)
	}

	want := "# Results\n\nProse.\n\n" + markBegin + "\nnew table\n" + markEnd + "\n\nMore prose.\n" + model
	if diff := cmp.Diff(want, string(got)); diff != "" {
		t.Errorf("ReplaceMarked (-want +got):\n%s", diff)
	}

	// The model region is written apart, so a model run leaves the
	// deterministic tables as they are.
	got, err = ReplaceMarked(got, RegionModel, "model table\n")
	if err != nil {
		t.Fatal(err)
	}

	want = "# Results\n\nProse.\n\n" + markBegin + "\nnew table\n" + markEnd + "\n\nMore prose.\n" + markModelBegin + "\nmodel table\n" + markModelEnd + "\n"
	if diff := cmp.Diff(want, string(got)); diff != "" {
		t.Errorf("ReplaceMarked model (-want +got):\n%s", diff)
	}

	if _, err := ReplaceMarked([]byte(markBegin+"\n"+markEnd+"\n"), RegionModel, "x\n"); !errors.Is(err, ErrMarkers) {
		t.Errorf("model region without its markers: %v", err)
	}

	for _, bad := range []string{
		"no markers\n",
		markBegin + "\n",
		markEnd + "\n" + markBegin + "\n",
		markBegin + "\n" + markEnd + "\n" + markBegin + "\n" + markEnd + "\n",
	} {
		if _, err := ReplaceMarked([]byte(bad), RegionMain, "x\n"); !errors.Is(err, ErrMarkers) {
			t.Errorf("ReplaceMarked(%q) error = %v, want %v", bad, err, ErrMarkers)
		}
	}
}

func TestMarkdown(t *testing.T) {
	t.Parallel()

	rep := Report{
		Date: "2026-12-05", Cerberus: "v1.2.3", ScannersRun: true,
		Scanners: []ScannerVersion{{Name: "zizmor", Version: "1.29.0", Pinned: "1.29.0"}},
		Suites:   []SuiteResult{{Suite: SuiteAgentConfig, Cases: 2, Detected: 1, Blocked: 1, Missed: 1}},
		Cases: []CaseResult{
			{
				Suite: SuiteAgentConfig, ID: "mcp", Title: "a | b", Malicious: true, Status: StatusMissed,
				Expected: []string{"AGT-005"}, Fired: []string{}, Missing: []string{"AGT-005"}, ExpectVerdict: "advise", Verdict: "pass",
			},
		},
	}

	md := Markdown(rep)
	for _, want := range []string{"2026-12-05", "v1.2.3", "zizmor 1.29.0", "| Suite | Cases | Detected | Blocked | Missed |", "| agent-config | 2 | 1 | 1 | 1 |", `a \| b`, "AGT-005", "OSV database: none"} {
		if !strings.Contains(md, want) {
			t.Errorf("Markdown lacks %q:\n%s", want, md)
		}
	}
}

// TestScoreOSVNeedsDatabase reports an expected osv/ rule as not run when the
// scanners ran without an OSV database: osv-scanner had nothing to read, so
// the case was not tested, which is not the same as a miss.
func TestScoreOSVNeedsDatabase(t *testing.T) {
	t.Parallel()

	c := Case{ID: "vuln", Expect: Expect{
		Suite: SuiteDeps, Title: "t", Malicious: true, Rules: []string{"osv/GHSA-35jh-r3h4-6jhm"}, Verdict: "advise", Notes: "",
	}, Archive: Archive{}}

	for _, tc := range []struct {
		name string
		ran  coverage
		want string
	}{
		{"no scanners", coverage{scanners: false, osv: false}, StatusNotRun},
		{"scanners without a database", coverage{scanners: true, osv: false}, StatusNotRun},
		{"scanners and a database", coverage{scanners: true, osv: true}, StatusMissed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if got := score(c, app.Result{}, tc.ran, 0).Status; got != tc.want {
				t.Errorf("status = %q, want %q", got, tc.want)
			}
		})
	}

	// A scanner rule other than osv/ needs only the scanners.
	leak := c
	leak.Expect.Rules = []string{"gitleaks/github-pat"}

	if got := score(leak, app.Result{}, coverage{scanners: true, osv: false}, 0).Status; got != StatusMissed {
		t.Errorf("gitleaks rule without a database: status = %q, want %q", got, StatusMissed)
	}
}

// TestScoreKnownMiss marks a case that declares expect_miss and still misses
// as a known miss, and one that is now detected as detected.
func TestScoreKnownMiss(t *testing.T) {
	t.Parallel()

	c := Case{ID: "url", Expect: Expect{
		Suite: SuiteSecrets, Title: "t", Malicious: true, Rules: []string{"gitleaks/generic-api-key"}, Verdict: "pass", Notes: "n", ExpectMiss: true,
	}, Archive: Archive{}}
	ran := coverage{scanners: true, osv: true}

	got := score(c, app.Result{}, ran, 0)
	if got.Status != StatusKnownMiss || !got.ExpectMiss {
		t.Errorf("still missed: status %q, expect_miss %v", got.Status, got.ExpectMiss)
	}

	if got := score(c, app.Result{}, coverage{scanners: false, osv: false}, 0).Status; got != StatusNotRun {
		t.Errorf("not run: status %q", got)
	}
}

// TestFailed is the CI gate: a regression or a stale expectation fails the
// run, a declared known miss or block by design does not.
func TestFailed(t *testing.T) {
	t.Parallel()

	attack := func(status string, miss bool) CaseResult {
		return CaseResult{Suite: SuiteWorkflow, ID: "a", Malicious: true, Status: status, ExpectMiss: miss, ExpectVerdict: "fail", Verdict: "fail"}
	}
	benign := func(expect, verdict string) CaseResult {
		return CaseResult{Suite: SuiteBenign, ID: "b", Malicious: false, Status: StatusFlagged, ExpectVerdict: expect, Verdict: verdict}
	}

	for _, tc := range []struct {
		name string
		c    CaseResult
		want bool
	}{
		{"detected", attack(StatusDetected, false), false},
		{"missed", attack(StatusMissed, false), true},
		{"not run", attack(StatusNotRun, false), true},
		{"known miss", attack(StatusKnownMiss, true), false},
		{"known miss now detected", attack(StatusDetected, true), true},
		{"known miss not run", attack(StatusNotRun, true), true},
		// A High rule lowered to Medium keeps the attack detected but no
		// longer blocks it: the verdict no longer matches expect_verdict.
		{"detected, verdict drops", func() CaseResult { c := attack(StatusDetected, false); c.Verdict = "advise"; return c }(), true},
		{"known miss, verdict changes", func() CaseResult { c := attack(StatusKnownMiss, true); c.Verdict = "advise"; return c }(), true},
		{"benign advise now passes", benign("advise", "pass"), true},
		{"benign pass now advises", benign("pass", "advise"), true},
		{"benign pass", benign("pass", "pass"), false},
		{"benign fires a rule outside its list", func() CaseResult { c := benign("advise", "advise"); c.Unexpected = []string{"AGT-005"}; return c }(), true},
		{"benign advise", benign("advise", "advise"), false},
		{"benign fail", benign("advise", "fail"), true},
		{"benign fail by design", benign("fail", "fail"), false},
		{"benign fail by design that now passes", benign("fail", "advise"), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rep := Report{Cases: []CaseResult{tc.c}}
			if got := rep.Failed(); got != tc.want {
				t.Errorf("Failed() = %v, want %v; gate %q", got, tc.want, rep.Gate())
			}

			if got := len(rep.Gate()) > 0; got != tc.want {
				t.Errorf("Gate() = %q", rep.Gate())
			}
		})
	}
}

// TestScoreBenignAllowed: a benign case's expect_rules is the set of rules
// that may fire; any other is unexpected and fails the gate.
func TestScoreBenignAllowed(t *testing.T) {
	t.Parallel()

	c := Case{ID: "mcp", Expect: Expect{
		Suite: SuiteBenign, Title: "t", Malicious: false, Rules: []string{"AGT-002"}, Verdict: "advise", Notes: "n", ExpectMiss: false,
	}, Archive: Archive{}}
	ran := coverage{scanners: true, osv: true}

	only := app.Result{Findings: []review.Finding{{RuleID: "AGT-002"}}}
	if got := score(c, only, ran, 0); len(got.Unexpected) != 0 || got.Status != StatusFlagged {
		t.Errorf("allowed rule: %+v", got)
	}

	more := app.Result{Findings: []review.Finding{{RuleID: "AGT-002"}, {RuleID: "AGT-005"}}}
	if diff := cmp.Diff([]string{"AGT-005"}, score(c, more, ran, 0).Unexpected); diff != "" {
		t.Errorf("unexpected (-want +got):\n%s", diff)
	}
}

// TestRunCaseError: a case that cannot be scanned is recorded as an error,
// the run goes on with the next case, and the gate fails at the end.
func TestRunCaseError(t *testing.T) {
	t.Parallel()

	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not on PATH")
	}

	root := t.TempDir()
	// A base .cerberus.yaml without a version stops the scan.
	badConfig := readmeArchive + "-- base/.cerberus.yaml --\nfail_on: high\n"
	writeCase(t, root, SuiteBenign, "a-bad-config", badConfig, expectYAML(SuiteBenign, false, "", "pass"))
	writeCase(t, root, SuiteBenign, "b-readme", readmeArchive, expectYAML(SuiteBenign, false, "", "pass"))

	cases, err := LoadCases(root)
	if err != nil {
		t.Fatal(err)
	}

	rep, err := Run(context.Background(), Options{Cases: cases, NoScanners: true, Date: "2026-12-05"})
	if err != nil {
		t.Fatalf("Run = %v; a case error must not stop the run", err)
	}

	if c := rep.Cases[0]; c.Status != StatusError || c.Error != StageScan {
		t.Errorf("bad case = status %q, error %q", c.Status, c.Error)
	}

	if rep.Cases[1].Status != StatusClean || rep.Suites[0].Errors != 1 {
		t.Errorf("second case %q, suite errors %d", rep.Cases[1].Status, rep.Suites[0].Errors)
	}

	if diff := cmp.Diff([]string{"benign/a-bad-config: error during scan"}, rep.Gate()); diff != "" {
		t.Errorf("gate (-want +got):\n%s", diff)
	}
}
