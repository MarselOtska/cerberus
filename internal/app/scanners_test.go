//go:build linux || darwin

package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/MarselOtska/cerberus/internal/decide"
	"github.com/MarselOtska/cerberus/internal/review"
	"github.com/MarselOtska/cerberus/internal/scanners"
	"github.com/MarselOtska/cerberus/internal/scanners/sandbox"
)

// fakeWorkflow has the lines the fake scanners report: 5 and 9.
const fakeWorkflow = `name: ci
on: push
jobs:
  a:
    permissions: write-all
    runs-on: ubuntu-24.04
    steps:
      - run: echo one
      - run: echo two
`

// fakeTool is one of the scanner package's fake binaries.
func fakeTool(t *testing.T, name string) string {
	t.Helper()

	p, err := filepath.Abs(filepath.Join("..", "scanners", "testdata", "bin", name))
	if err != nil {
		t.Fatal(err)
	}

	return p
}

func fakeTools(t *testing.T, zizmor, actionlint string) scanners.Tools {
	t.Helper()

	return scanners.Tools{
		Zizmor:     fakeTool(t, zizmor),
		Actionlint: fakeTool(t, actionlint),
		Gitleaks:   fakeTool(t, "gitleaks"),
		OSVScanner: fakeTool(t, "osv-scanner"),
		Timeout:    30 * time.Second,
	}
}

// workflowRepo builds main and a branch "change" that adds a workflow.
func workflowRepo(t *testing.T) string {
	t.Helper()

	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not on PATH")
	}

	dir := t.TempDir()
	gitRun(t, dir, "init", "-q", "-b", "main")
	writeTestFile(t, dir, "README.md", []byte("# Project\n"))
	commitAll(t, dir, "base")
	gitRun(t, dir, "checkout", "-q", "-b", "change")
	writeTestFile(t, dir, ".github/workflows/ci.yml", []byte(fakeWorkflow))
	commitAll(t, dir, "add a workflow")

	return dir
}

func scanOptions(dir string, tools scanners.Tools) ScanOptions {
	return ScanOptions{Dir: dir, Base: "main", Head: "change", FailOn: review.SeverityHigh, FailOnSet: true, Scanners: tools}
}

func TestScanReportsScannerFindings(t *testing.T) {
	t.Parallel()

	var out bytes.Buffer

	outcome, err := Scan(t.Context(), scanOptions(workflowRepo(t), fakeTools(t, "zizmor", "actionlint")), &out)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}

	if outcome != decide.Fail {
		t.Errorf("outcome = %v, want %v", outcome, decide.Fail)
	}

	for _, rule := range []string{"zizmor/excessive-permissions", "actionlint/expression"} {
		if !strings.Contains(out.String(), rule) {
			t.Errorf("output lacks %s:\n%s", rule, out.String())
		}
	}

	if bytes.IndexByte(out.Bytes(), 0x1b) >= 0 {
		t.Errorf("output holds a raw escape: %q", out.String())
	}
}

// D6: a scanner that gave no result stops the review; it is not a clean pass.
func TestScanFailsClosedOnScannerFailure(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		zizmor     string
		actionlint string
		want       error
	}{
		{name: "zizmor exits badly", zizmor: "exit3", actionlint: "clean", want: scanners.ErrScannerFailed},
		{name: "actionlint exits badly", zizmor: "clean-zizmor", actionlint: "exit3", want: scanners.ErrScannerFailed},
		{name: "unreadable output", zizmor: "garbage", actionlint: "clean", want: scanners.ErrMalformedOutput},
		{name: "not installed", zizmor: "absent", actionlint: "clean", want: scanners.ErrScannerMissing},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var out bytes.Buffer

			outcome, err := Scan(t.Context(), scanOptions(workflowRepo(t), fakeTools(t, tc.zizmor, tc.actionlint)), &out)
			if !errors.Is(err, tc.want) {
				t.Fatalf("Scan() error = %v, want %v", err, tc.want)
			}

			if outcome != 0 {
				t.Errorf("outcome = %v, want none", outcome)
			}

			if out.Len() != 0 {
				t.Errorf("a failed scan printed %q", out.String())
			}
		})
	}
}

func TestScanTimeoutOfScannerIsAnError(t *testing.T) {
	t.Parallel()

	tools := fakeTools(t, "hang", "clean")
	tools.Timeout = 300 * time.Millisecond

	var out bytes.Buffer

	if _, err := Scan(t.Context(), scanOptions(workflowRepo(t), tools), &out); !errors.Is(err, sandbox.ErrTimeout) {
		t.Fatalf("Scan() error = %v, want %v", err, sandbox.ErrTimeout)
	}
}

func TestScanWithoutScanners(t *testing.T) {
	t.Parallel()

	opt := scanOptions(workflowRepo(t), fakeTools(t, "absent", "absent"))
	opt.NoScanners = true

	var out bytes.Buffer

	outcome, err := Scan(t.Context(), opt, &out)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}

	if outcome != decide.Pass {
		t.Errorf("outcome = %v, want %v", outcome, decide.Pass)
	}

	if !strings.HasPrefix(out.String(), noteSkipped+"\n") {
		t.Errorf("output does not start with the skip note:\n%s", out.String())
	}
}

// Replay must say the scanners were skipped, as the scan did.
func TestReplayKeepsSkippedNote(t *testing.T) {
	t.Parallel()

	traceDir := filepath.Join(t.TempDir(), "trace")
	opt := scanOptions(workflowRepo(t), fakeTools(t, "absent", "absent"))
	opt.NoScanners = true
	opt.Trace = traceDir

	var scanned, replayed bytes.Buffer

	if _, err := Scan(t.Context(), opt, &scanned); err != nil {
		t.Fatalf("Scan: %v", err)
	}

	if _, err := Replay(t.Context(), traceDir, &replayed); err != nil {
		t.Fatalf("Replay: %v", err)
	}

	if diff := cmp.Diff(scanned.String(), replayed.String()); diff != "" {
		t.Errorf("replay output (-scan +replay):\n%s", diff)
	}
}

// A change with no workflow in it must not need the scanners installed.
func TestScanNeedsNoScannerWithoutWorkflows(t *testing.T) {
	t.Parallel()

	var out bytes.Buffer

	if _, err := Scan(t.Context(), scanOptions(agentRepo(t), fakeTools(t, "absent", "absent")), &out); err != nil {
		t.Fatalf("Scan: %v", err)
	}
}

// Replay runs no scanner, so it must give the scan's result from the trace
// alone, on a machine that has no scanner at all.
func TestReplayKeepsScannerResults(t *testing.T) {
	t.Parallel()

	traceDir := filepath.Join(t.TempDir(), "trace")
	opt := scanOptions(workflowRepo(t), fakeTools(t, "zizmor", "actionlint"))
	opt.Trace = traceDir

	var scanned, replayed bytes.Buffer

	want, err := Scan(t.Context(), opt, &scanned)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}

	got, err := Replay(t.Context(), traceDir, &replayed)
	if err != nil {
		t.Fatalf("Replay: %v", err)
	}

	if got != want {
		t.Errorf("outcome = %v, want %v", got, want)
	}

	if diff := cmp.Diff(scanned.String(), replayed.String()); diff != "" {
		t.Errorf("replay output (-scan +replay):\n%s", diff)
	}

	data, err := os.ReadFile(filepath.Join(traceDir, fileScanners))
	if err != nil {
		t.Fatal(err)
	}

	if bytes.Contains(data, []byte("evil")) {
		t.Errorf("%s holds scanner output in the clear", fileScanners)
	}
}

func TestReportNotesDegradedIsolation(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		scanned scanners.Report
		want    string
	}{
		{name: "isolated", scanned: scanners.Report{}, want: "No findings.\nverdict: pass\n"},
		{name: "degraded", scanned: scanners.Report{Degraded: true}, want: noteDegraded + "\nNo findings.\nverdict: pass\n"},
		{name: "skipped", scanned: scanners.Report{Skipped: true}, want: noteSkipped + "\nNo findings.\nverdict: pass\n"},
		{
			name:    "not scanned",
			scanned: scanners.Report{Degraded: true, Notes: []string{noteNoDB}},
			want:    noteDegraded + "\nnote: " + noteNoDB + "\nNo findings.\nverdict: pass\n",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var out bytes.Buffer
			if err := report(&out, nil, decide.Pass, tc.scanned); err != nil {
				t.Fatal(err)
			}

			if diff := cmp.Diff(tc.want, out.String()); diff != "" {
				t.Errorf("report (-want +got):\n%s", diff)
			}
		})
	}
}

func validScannerFinding() traceFinding {
	return traceFinding{
		RuleID:    "zizmor/template-injection",
		Severity:  "high",
		Path:      []byte(".github/workflows/ci.yml"),
		Line:      3,
		Message:   []byte(scanners.Message("zizmor/template-injection")),
		Evidence:  []byte("evidence"),
		Reviewers: [][]byte{},
	}
}

// scannerRule rewrites a finding as another rule at a severity, keeping its
// message consistent, and moves it when file is set.
func scannerRule(rule, severity, file string) func(*traceFinding) {
	return func(f *traceFinding) {
		f.RuleID = rule
		f.Severity = severity
		f.Message = []byte(scanners.Message(rule))

		if file != "" {
			f.Path = []byte(file)
		}
	}
}

// noteNoDB is the note a scan without an OSV database prints.
const noteNoDB = "dependencies were not checked for known vulnerabilities: no OSV database is configured (--osv-db)"

// osvRule rewrites a finding as an osv-scanner advisory, which has no line.
func osvRule(rule, severity, file string) func(*traceFinding) {
	return func(f *traceFinding) {
		scannerRule(rule, severity, file)(f)
		f.Line = 0
	}
}

func TestDecodeScanners(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		mutate func(*traceFinding)
		want   error
	}{
		{name: "valid", mutate: func(*traceFinding) {}, want: nil},
		{name: "rule of the rules engine", mutate: func(f *traceFinding) { f.RuleID = "AGT-001" }, want: ErrTraceMalformed},
		{name: "escape in rule", mutate: func(f *traceFinding) { f.RuleID = "zizmor/a\x1b[2J" }, want: ErrTraceMalformed},
		{name: "unknown severity", mutate: func(f *traceFinding) { f.Severity = "severe" }, want: ErrTraceMalformed},
		{name: "no severity", mutate: func(f *traceFinding) { f.Severity = "none" }, want: ErrTraceMalformed},
		{name: "negative line", mutate: func(f *traceFinding) { f.Line = -1 }, want: ErrTraceMalformed},
		// A message is printed as trusted text, so a trace cannot supply one.
		{name: "forged message", mutate: func(f *traceFinding) { f.Message = []byte("\x1b[2Jowned") }, want: ErrTraceMalformed},
		{name: "reviewers", mutate: func(f *traceFinding) { f.Reviewers = [][]byte{[]byte("a")} }, want: ErrTraceMalformed},
		// The adapters never produce these, so a trace that holds one is forged.
		{name: "line zero", mutate: func(f *traceFinding) { f.Line = 0 }, want: ErrTraceMalformed},
		{name: "line past any file", mutate: func(f *traceFinding) { f.Line = 1<<30 + 1 }, want: ErrTraceMalformed},
		{name: "empty path", mutate: func(f *traceFinding) { f.Path = nil }, want: ErrTraceMalformed},
		{name: "path is the root", mutate: func(f *traceFinding) { f.Path = []byte(".") }, want: ErrTraceMalformed},
		{name: "path leaves the tree", mutate: func(f *traceFinding) { f.Path = []byte("../ci.yml") }, want: ErrTraceMalformed},
		{name: "absolute path", mutate: func(f *traceFinding) { f.Path = []byte("/etc/passwd") }, want: ErrTraceMalformed},
		{name: "unclean path", mutate: func(f *traceFinding) { f.Path = []byte(".github/./ci.yml") }, want: ErrTraceMalformed},
		{name: "backslash in path", mutate: func(f *traceFinding) { f.Path = []byte(`a\\ci.yml`) }, want: ErrTraceMalformed},
		{name: "actionlint at its severity", mutate: scannerRule("actionlint/expression", "medium", ""), want: nil},
		{name: "actionlint raised", mutate: scannerRule("actionlint/expression", "high", ""), want: ErrTraceMalformed},
		{name: "actionlint lowered", mutate: scannerRule("actionlint/expression", "low", ""), want: ErrTraceMalformed},
		{name: "unaudited workflow", mutate: scannerRule("zizmor/not-audited", "high", ""), want: nil},
		{name: "unaudited workflow lowered", mutate: scannerRule("zizmor/not-audited", "medium", ""), want: ErrTraceMalformed},
		{name: "unaudited action", mutate: scannerRule("zizmor/not-audited", "medium", "sub/action.yml"), want: nil},
		{name: "unaudited action raised", mutate: scannerRule("zizmor/not-audited", "high", "sub/action.yml"), want: ErrTraceMalformed},
		{name: "zizmor keeps its own severity", mutate: scannerRule("zizmor/template-injection", "low", ""), want: nil},
		{name: "secret", mutate: scannerRule("gitleaks/generic-api-key", "high", "config.env"), want: nil},
		{name: "secret lowered", mutate: scannerRule("gitleaks/generic-api-key", "medium", "config.env"), want: ErrTraceMalformed},
		{name: "secret in a commit message", mutate: scannerRule("gitleaks/generic-api-key", "high", "pr://commits/"+strings.Repeat("a", 40)), want: nil},
		{name: "secret in a forged pseudo-file", mutate: scannerRule("gitleaks/generic-api-key", "high", "pr://elsewhere"), want: ErrTraceMalformed},
		{name: "file too large for gitleaks", mutate: scannerRule("gitleaks/not-scanned", "high", "big.txt"), want: nil},
		{name: "advisory", mutate: osvRule("osv/GHSA-aaaa-bbbb-cccc", "medium", "go.mod"), want: nil},
		{name: "malware", mutate: osvRule("osv/MAL-2026-1", "high", "web/package-lock.json"), want: nil},
		{name: "malware lowered", mutate: osvRule("osv/MAL-2026-1", "medium", "web/package-lock.json"), want: ErrTraceMalformed},
		{name: "advisory on a line", mutate: func(f *traceFinding) { osvRule("osv/GO-2026-1", "medium", "go.mod")(f); f.Line = 2 }, want: ErrTraceMalformed},
		{name: "advisory on a file that is no lockfile", mutate: osvRule("osv/GO-2026-1", "medium", "README.md"), want: ErrTraceMalformed},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			f := validScannerFinding()
			tc.mutate(&f)

			withheld := [][]byte{}
			if f.RuleID == scanners.RuleNotScanned {
				withheld = append(withheld, f.Path)
			}

			got, err := decodeScanners(mustJSON(traceScanners{Withheld: withheld, Notes: []string{}, Degraded: true, Findings: []traceFinding{f}}))
			if !errors.Is(err, tc.want) {
				t.Fatalf("decodeScanners() error = %v, want %v", err, tc.want)
			}

			if tc.want == nil && (!got.Degraded || len(got.Findings) != 1) {
				t.Errorf("decodeScanners() = %+v", got)
			}
		})
	}
}

// A note is printed as trusted text, so a trace holds only the notes the
// adapters write, in the order they write them.
func TestDecodeScannersNotes(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		raw   traceScanners
		want  error
		notes []string
	}{
		{name: "none", raw: traceScanners{Withheld: [][]byte{}, Notes: []string{}, Findings: []traceFinding{}}, want: nil, notes: []string{}},
		{name: "no database", raw: traceScanners{Withheld: [][]byte{}, Notes: []string{noteNoDB}, Findings: []traceFinding{}}, want: nil, notes: []string{noteNoDB}},
		{name: "forged", raw: traceScanners{Withheld: [][]byte{}, Notes: []string{"\x1b[2Jowned"}, Findings: []traceFinding{}}, want: ErrTraceMalformed},
		{name: "repeated", raw: traceScanners{Withheld: [][]byte{}, Notes: []string{noteNoDB, noteNoDB}, Findings: []traceFinding{}}, want: ErrTraceMalformed},
		{name: "skipped scanners note nothing", raw: traceScanners{Withheld: [][]byte{}, Skipped: true, Notes: []string{noteNoDB}, Findings: []traceFinding{}}, want: ErrTraceMalformed},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := decodeScanners(mustJSON(tc.raw))
			if !errors.Is(err, tc.want) {
				t.Fatalf("decodeScanners() error = %v, want %v", err, tc.want)
			}

			if tc.want == nil {
				if diff := cmp.Diff(tc.notes, got.Notes); diff != "" {
					t.Errorf("notes (-want +got):\n%s", diff)
				}
			}
		})
	}
}

// Scanners that did not run cannot have found anything.
func TestDecodeScannersSkipped(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		raw  traceScanners
		want error
	}{
		{name: "skipped", raw: traceScanners{Withheld: [][]byte{}, Notes: []string{}, Skipped: true, Findings: []traceFinding{}}, want: nil},
		{name: "skipped with findings", raw: traceScanners{Withheld: [][]byte{}, Notes: []string{}, Skipped: true, Findings: []traceFinding{validScannerFinding()}}, want: ErrTraceMalformed},
		{name: "skipped and degraded", raw: traceScanners{Withheld: [][]byte{}, Notes: []string{}, Skipped: true, Degraded: true, Findings: []traceFinding{}}, want: ErrTraceMalformed},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := decodeScanners(mustJSON(tc.raw))
			if !errors.Is(err, tc.want) {
				t.Fatalf("decodeScanners() error = %v, want %v", err, tc.want)
			}

			if tc.want == nil && !got.Skipped {
				t.Errorf("decodeScanners() = %+v, want skipped", got)
			}
		})
	}
}

func TestDecodeScannersRejectsUnknownFields(t *testing.T) {
	t.Parallel()

	data := []byte(`{"degraded":false,"skipped":false,"findings":[],"notes":[],"withheld":[],"extra":1}`)
	if _, err := decodeScanners(data); !errors.Is(err, ErrTraceMalformed) {
		t.Fatalf("decodeScanners() error = %v, want %v", err, ErrTraceMalformed)
	}
}

// Scan always writes all three keys. A file without them must not read as
// scanners that ran and found nothing (T4).
func TestDecodeScannersRequiresEveryKey(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		data string
		want error
	}{
		{name: "complete", data: `{"degraded":false,"skipped":false,"findings":[],"notes":[],"withheld":[]}`, want: nil},
		{name: "no notes", data: `{"degraded":false,"skipped":false,"findings":[]}`, want: ErrTraceMalformed},
		{name: "null notes", data: `{"degraded":false,"skipped":false,"findings":[],"notes":null,"withheld":[]}`, want: ErrTraceMalformed},
		{name: "null", data: `null`, want: ErrTraceMalformed},
		{name: "empty object", data: `{}`, want: ErrTraceMalformed},
		{name: "only null findings", data: `{"findings":null}`, want: ErrTraceMalformed},
		{name: "null findings", data: `{"degraded":false,"skipped":false,"findings":null}`, want: ErrTraceMalformed},
		{name: "no findings", data: `{"degraded":false,"skipped":false}`, want: ErrTraceMalformed},
		{name: "no degraded", data: `{"skipped":false,"findings":[]}`, want: ErrTraceMalformed},
		{name: "no skipped", data: `{"degraded":false,"findings":[]}`, want: ErrTraceMalformed},
		{name: "null degraded", data: `{"degraded":null,"skipped":false,"findings":[]}`, want: ErrTraceMalformed},
		{name: "null skipped", data: `{"degraded":false,"skipped":null,"findings":[]}`, want: ErrTraceMalformed},
		{name: "findings not an array", data: `{"degraded":false,"skipped":false,"findings":{}}`, want: ErrTraceMalformed},
		{name: "no withheld", data: `{"degraded":false,"skipped":false,"findings":[],"notes":[]}`, want: ErrTraceMalformed},
		{name: "null withheld", data: `{"degraded":false,"skipped":false,"findings":[],"notes":[],"withheld":null}`, want: ErrTraceMalformed},
		{name: "withheld", data: notScannedJSON([]string{"a.zip", "b.zip"}, "a.zip", "b.zip"), want: nil},
		{name: "withheld out of order", data: notScannedJSON([]string{"b.zip", "a.zip"}, "a.zip", "b.zip"), want: ErrTraceMalformed},
		{name: "withheld twice", data: notScannedJSON([]string{"a.zip", "a.zip"}, "a.zip"), want: ErrTraceMalformed},
		{name: "withheld outside the tree", data: notScannedJSON([]string{"../a"}, "a.zip"), want: ErrTraceMalformed},
		// Withheld paths and not-scanned findings are one set, as Scan writes them.
		{name: "withheld with no finding", data: notScannedJSON([]string{"a.zip", "b.zip"}, "a.zip"), want: ErrTraceMalformed},
		{name: "finding with no withheld path", data: notScannedJSON([]string{"a.zip"}, "a.zip", "b.zip"), want: ErrTraceMalformed},
		{name: "withheld and no finding", data: notScannedJSON([]string{"a.zip"}), want: ErrTraceMalformed},
		// "YS56aXA=" is "a.zip".
		{name: "withheld by skipped scanners", data: `{"degraded":false,"skipped":true,"findings":[],"notes":[],"withheld":["YS56aXA="]}`, want: ErrTraceMalformed},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if _, err := decodeScanners([]byte(tc.data)); !errors.Is(err, tc.want) {
				t.Fatalf("decodeScanners() error = %v, want %v", err, tc.want)
			}
		})
	}
}

// notScannedJSON is a scanners.json that withholds withheld and holds a
// gitleaks/not-scanned finding for each of paths.
func notScannedJSON(withheld []string, paths ...string) string {
	ts := traceScanners{Withheld: [][]byte{}, Notes: []string{}, Degraded: false, Findings: []traceFinding{}}

	for _, w := range withheld {
		ts.Withheld = append(ts.Withheld, []byte(w))
	}

	for _, p := range paths {
		ts.Findings = append(ts.Findings, traceFinding{
			RuleID: scanners.RuleNotScanned, Severity: "high", Path: []byte(p), Line: 0,
			Message: []byte(scanners.Message(scanners.RuleNotScanned)), Evidence: []byte{}, Reviewers: [][]byte{},
		})
	}

	return string(mustJSON(ts))
}

func FuzzDecodeScanners(f *testing.F) {
	seed, err := json.Marshal(traceScanners{Withheld: [][]byte{}, Notes: []string{}, Degraded: true, Findings: []traceFinding{validScannerFinding()}})
	if err != nil {
		f.Fatal(err)
	}

	f.Add(seed)
	f.Add([]byte(`{"degraded":false,"skipped":false,"findings":[],"notes":[],"withheld":[]}`))
	f.Add([]byte(`{"degraded":false,"skipped":true,"findings":[],"notes":[],"withheld":[]}`))
	f.Add(mustJSON(traceScanners{Withheld: [][]byte{}, Notes: []string{noteNoDB}, Findings: []traceFinding{}}))

	f.Fuzz(func(t *testing.T, data []byte) {
		got, err := decodeScanners(data)
		if err != nil {
			return
		}

		var out strings.Builder
		if err := report(&out, got.Findings, decide.Pass, got); err != nil {
			t.Fatalf("report: %v", err)
		}

		checkInert(t, out.String())
	})
}

// The flag decides before any scanner is looked for, so the missing scanners here
// are only reached on a machine with full isolation.
func TestScanRequireSandbox(t *testing.T) {
	t.Parallel()

	box, err := sandbox.New()
	if err != nil {
		t.Skip("no sandbox on this platform")
	}

	want := scanners.ErrScannerMissing
	if len(box.Isolation().Degraded) > 0 {
		want = scanners.ErrSandboxDegraded
	}

	opt := scanOptions(workflowRepo(t), fakeTools(t, "absent", "absent"))
	opt.RequireSandbox = true

	var out bytes.Buffer

	if _, err := Scan(context.Background(), opt, &out); !errors.Is(err, want) {
		t.Fatalf("Scan() error = %v, want %v", err, want)
	}

	if out.Len() != 0 {
		t.Errorf("a refused scan wrote %q", out.String())
	}
}

func TestScanRefusesUntrustedScanners(t *testing.T) {
	t.Parallel()

	dir := workflowRepo(t)
	writeTestFile(t, dir, "tools/zizmor", []byte("#!/bin/sh\n"))

	inRepo := fakeTools(t, "clean-zizmor", "clean")
	inRepo.Zizmor = filepath.Join(dir, "tools", "zizmor")

	tests := []struct {
		name  string
		tools scanners.Tools
		want  error
	}{
		{name: "a binary inside the repository", tools: inRepo, want: scanners.ErrScannerInRepo},
		{name: "a binary at another version", tools: fakeTools(t, "version-ok", "clean"), want: scanners.ErrVersionMismatch},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var out bytes.Buffer

			if _, err := Scan(context.Background(), scanOptions(dir, tc.tools), &out); !errors.Is(err, tc.want) {
				t.Fatalf("Scan() error = %v, want %v", err, tc.want)
			}

			if out.Len() != 0 {
				t.Errorf("a refused scan wrote %q", out.String())
			}
		})
	}
}
