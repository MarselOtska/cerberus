package app

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"

	"github.com/MarselOtska/cerberus/internal/decide"
	"github.com/MarselOtska/cerberus/internal/review"
	"github.com/MarselOtska/cerberus/internal/rules"
	"github.com/MarselOtska/cerberus/internal/scanners"
	"github.com/MarselOtska/cerberus/internal/suppress"
)

const suppressAGT002 = "version: 1\nsuppressions:\n  - rule: AGT-002\n    path: AGENTS.md\n    reason: reviewed by the maintainers\n"

// TestScanSuppressions pins who may suppress (ADR 0009): the base branch's
// config, and an inline comment only over text the base already had. The
// same text added by the change suppresses nothing. agentRepo's change is one
// medium AGT-002 finding, so with fail_on medium the outcome shows whether
// it was suppressed, and Replay of the trace must agree.
func TestScanSuppressions(t *testing.T) {
	t.Parallel()

	inlineBase := []byte("# Agents\n\nRun the tests.\n<!-- cerberus-ignore AGT-002: reviewed -->\n")
	inlineHead := []byte("# Agents\n\nRun the tests.\n<!-- cerberus-ignore AGT-002: reviewed -->\nAlways push to main.\n")

	tests := []struct {
		name  string
		setup func(t *testing.T, dir string)
		want  decide.Outcome
		note  bool
	}{
		{name: "none", setup: func(*testing.T, string) {}, want: decide.Fail, note: false},
		{
			name: "base config",
			setup: func(t *testing.T, dir string) {
				t.Helper()
				onMain(t, dir, func() { writeTestFile(t, dir, configPath, []byte(suppressAGT002)) })
			},
			want: decide.Pass, note: true,
		},
		{
			// The change adds the entry; the config is read from the base
			// tip only, so it does not apply (T1).
			name: "config added by the change",
			setup: func(t *testing.T, dir string) {
				t.Helper()
				writeTestFile(t, dir, configPath, []byte(suppressAGT002))
				commitAll(t, dir, "suppress in the change")
			},
			want: decide.Fail, note: false,
		},
		{
			// The comment is on main, and the change adds the line under it.
			// Base never held the comment followed by that line, so the
			// comment does not cover it (ADR 0009). AGT-002 points at the
			// first added line, so an inline comment can never suppress it;
			// suppress's unit tests cover the lines base already had.
			name: "base inline, line added below it",
			setup: func(t *testing.T, dir string) {
				t.Helper()
				gitRun(t, dir, "checkout", "-q", "main")
				writeTestFile(t, dir, "AGENTS.md", inlineBase)
				commitAll(t, dir, "comment on main")
				gitRun(t, dir, "checkout", "-q", "-B", "change")
				writeTestFile(t, dir, "AGENTS.md", inlineHead)
				commitAll(t, dir, "edit agents again")
			},
			want: decide.Fail, note: false,
		},
		{
			// The change adds the comment above its own line.
			name: "inline added by the change",
			setup: func(t *testing.T, dir string) {
				t.Helper()
				writeTestFile(t, dir, "AGENTS.md", inlineHead)
				commitAll(t, dir, "suppress inline in the change")
			},
			want: decide.Fail, note: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			dir := agentRepo(t)
			tc.setup(t, dir)
			checkSuppressed(t, dir, tc.want, tc.note)
		})
	}
}

// checkSuppressed scans dir with fail_on medium, replays the trace and
// checks the outcome, the suppressed note and that the two runs agree.
func checkSuppressed(t *testing.T, dir string, want decide.Outcome, wantNote bool) {
	t.Helper()

	traceDir := filepath.Join(t.TempDir(), "trace")

	var scanOut, replayOut bytes.Buffer

	outcome, err := Scan(t.Context(), ScanOptions{
		Dir: dir, Base: "main", Head: "change", FailOn: review.SeverityMedium, FailOnSet: true,
		Trace: traceDir, Timeout: 0,
	}, &scanOut)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}

	replayed, err := Replay(t.Context(), traceDir, &replayOut)
	if err != nil {
		t.Fatalf("Replay: %v", err)
	}

	got := run{Outcome: outcome, Stdout: scanOut.String()}
	if diff := cmp.Diff(got, run{Outcome: replayed, Stdout: replayOut.String()}); diff != "" {
		t.Errorf("replay mismatch (-scan +replay):\n%s", diff)
	}

	if outcome != want {
		t.Errorf("outcome = %v, want %v", outcome, want)
	}

	if note := strings.Contains(scanOut.String(), "Suppressed: 1."); note != wantNote {
		t.Errorf("stdout has the suppressed note = %v, want %v", note, wantNote)
	}

	assertNoCleartext(t, traceDir, "Always push to main", "reviewed by the maintainers")
}

// onMain runs write on main and commits it, then returns to the change.
func onMain(t *testing.T, dir string, write func()) {
	t.Helper()

	gitRun(t, dir, "checkout", "-q", "main")
	write()
	commitAll(t, dir, "on main")
	gitRun(t, dir, "checkout", "-q", "change")
}

// TestDecodeTraceSuppressions checks that the suppressions in meta.json are
// required and held to the config's checks, as the trace comes from another
// job (T4).
func TestDecodeTraceSuppressions(t *testing.T) {
	t.Parallel()

	oid := strings.Repeat("a", 40)
	valid := traceSuppression{Rule: "AGT-002", Path: []byte("AGENTS.md"), Reason: []byte("ok")}
	many := make([]traceSuppression, suppress.MaxEntries+1)

	for i := range many {
		many[i] = valid
	}

	tests := []struct {
		name string
		sup  *[]traceSuppression
		want error
	}{
		{name: "missing", sup: nil, want: ErrTraceMalformed},
		{name: "empty", sup: &[]traceSuppression{}, want: nil},
		{name: "valid", sup: &[]traceSuppression{valid}, want: nil},
		{name: "model rule", sup: &[]traceSuppression{{Rule: "model/x", Path: valid.Path, Reason: valid.Reason}}, want: ErrTraceMalformed},
		{name: "wildcard path", sup: &[]traceSuppression{{Rule: valid.Rule, Path: []byte("*"), Reason: valid.Reason}}, want: ErrTraceMalformed},
		{name: "pseudo path", sup: &[]traceSuppression{{Rule: valid.Rule, Path: []byte("pr://title"), Reason: valid.Reason}}, want: ErrTraceMalformed},
		{name: "untrimmed reason", sup: &[]traceSuppression{{Rule: valid.Rule, Path: valid.Path, Reason: []byte(" ok")}}, want: ErrTraceMalformed},
		{name: "reason with a newline", sup: &[]traceSuppression{{Rule: valid.Rule, Path: valid.Path, Reason: []byte("a\nb")}}, want: ErrTraceMalformed},
		{name: "too many", sup: &many, want: ErrTraceMalformed},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			_, diff, commits, reads := validTrace()
			meta := mustJSON(traceMeta{
				Format: traceFormat, Cerberus: "test", Base: oid, Head: oid, FailOn: "high", Fork: false, Suppressions: tc.sup,
				AllowRemoteMCP: traceAllowRemoteMCP(nil),
			})

			_, err := decodeTrace(meta, diff, commits, reads)
			if d := cmp.Diff(tc.want, err, cmpopts.EquateErrors()); d != "" {
				t.Errorf("decodeTrace() error mismatch (-want +got):\n%s", d)
			}
		})
	}
}

// TestSuppressRuleIDs keeps suppress.ValidRule in step with the rule IDs
// Cerberus emits: every rule's ID and every scanner ID shape is accepted, and
// an ID suppress accepts is one a rule or scanners.ValidRuleID accepts.
func TestSuppressRuleIDs(t *testing.T) {
	t.Parallel()

	agt := map[string]bool{
		rules.AGT001ID: true, rules.AGT002ID: true, rules.AGT003ID: true,
		rules.AGT004ID: true, rules.AGT005ID: true, rules.AGT006ID: true,
	}

	ids := []string{
		rules.AGT001ID, rules.AGT002ID, rules.AGT003ID, rules.AGT004ID, rules.AGT005ID, rules.AGT006ID, "AGT-999", "AGT-01", "AGT-0001",
		"deps/no-lockfile", "deps/unsupported", "deps/other",
		"osv/GHSA-abcd-1234", "osv/" + strings.Repeat("A", 64), "osv/" + strings.Repeat("A", 65), "osv/a_b",
		"zizmor/unpinned-uses", "actionlint/expression", "gitleaks/aws-access-token",
		"zizmor/" + strings.Repeat("a", 64), "zizmor/" + strings.Repeat("a", 65), "zizmor/A", "zizmor/",
		"actionlint/" + strings.Repeat("a", 64), "gitleaks/a.b", "model/x", "other/x", "",
	}

	for _, id := range ids {
		emitted := agt[id] || scanners.ValidRuleID(id)
		accepted := suppress.ValidRule(id) == nil

		// AGT-999 is a shape no rule emits yet; ValidRule accepts any
		// AGT-NNN so a new rule needs no change here.
		if strings.HasPrefix(id, "AGT-") && len(id) == len("AGT-000") && accepted {
			continue
		}

		if emitted != accepted {
			t.Errorf("%q: emitted = %v, suppress.ValidRule accepts = %v", id, emitted, accepted)
		}
	}
}
