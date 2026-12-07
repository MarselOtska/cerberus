package app

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/MarselOtska/cerberus/internal/decide"
	prreport "github.com/MarselOtska/cerberus/internal/report"
	"github.com/MarselOtska/cerberus/internal/review"
)

// readmeRepo builds main and a branch "change" that edits only README.md,
// which no rule reports.
func readmeRepo(t *testing.T) string {
	t.Helper()

	dir := agentRepo(t)
	gitRun(t, dir, "checkout", "-q", "main")
	gitRun(t, dir, "checkout", "-q", "-B", "change")
	writeTestFile(t, dir, "README.md", []byte("# Project\n"))
	commitAll(t, dir, "add readme")

	return dir
}

// reportTrace scans repo into a new trace directory and returns it.
func reportTrace(t *testing.T, repo string, failOn review.Severity) string {
	t.Helper()

	return scanTrace(t, repo, failOn, false)
}

// scanTrace is reportTrace for a change that comes from a fork or not.
func scanTrace(t *testing.T, repo string, failOn review.Severity, fork bool) string {
	t.Helper()

	traceDir := filepath.Join(t.TempDir(), "trace")

	_, err := Scan(t.Context(), ScanOptions{
		Dir: repo, Base: "main", Head: "change", FailOn: failOn, FailOnSet: true, Trace: traceDir, Timeout: 0,
		NoScanners: true, Fork: fork,
	}, &bytes.Buffer{})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}

	return traceDir
}

// readOptional reads a file, or reports that it does not exist.
func readOptional(t *testing.T, name string) (string, bool) {
	t.Helper()

	data, err := os.ReadFile(name)
	if errors.Is(err, fs.ErrNotExist) {
		return "", false
	}

	check(t, err)

	return string(data), true
}

const (
	earlierSummary = "## An earlier step\n\nleft as it was\n"
	plantedSARIF   = "planted SARIF\n"
)

type reportCase struct {
	name        string
	repo        func(*testing.T) string
	failOn      review.Severity
	tamper      bool
	sarifExists bool
	priorSum    string
	wantOutcome decide.Outcome
	wantErr     error
}

// TestReport: Report writes what Replay prints, plus a SARIF log and the
// summary, and only for a trace that verifies. Its outputs are compared with
// the report package's own rendering of the verified findings, so the test
// checks the wiring, not the rendering, which internal/report tests.
func TestReport(t *testing.T) {
	t.Parallel()

	tests := []reportCase{
		{name: "pass", repo: readmeRepo, failOn: review.SeverityHigh, wantOutcome: decide.Pass},
		{name: "advise", repo: agentRepo, failOn: review.SeverityHigh, wantOutcome: decide.Advise},
		{name: "blocked", repo: agentRepo, failOn: review.SeverityMedium, wantOutcome: decide.Fail},
		{
			name: "summary appended, not truncated", repo: agentRepo, failOn: review.SeverityMedium,
			priorSum: earlierSummary, wantOutcome: decide.Fail,
		},
		{
			name: "tampered trace writes nothing", repo: agentRepo, failOn: review.SeverityMedium,
			tamper: true, priorSum: earlierSummary, wantErr: ErrTraceDiverged,
		},
		{
			name: "existing SARIF file refused", repo: agentRepo, failOn: review.SeverityMedium,
			sarifExists: true, priorSum: earlierSummary, wantErr: fs.ErrExist,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			runReportCase(t, tc)
		})
	}
}

func runReportCase(t *testing.T, tc reportCase) {
	t.Helper()

	traceDir := reportTrace(t, tc.repo(t), tc.failOn)

	// The expected outputs come from the untampered trace.
	var wantStdout bytes.Buffer
	if _, err := Replay(t.Context(), traceDir, &wantStdout); err != nil {
		t.Fatalf("Replay: %v", err)
	}

	v, err := verifyTrace(t.Context(), traceDir)
	check(t, err)

	findings, outcome := v.findings, v.outcome

	var wantSARIF bytes.Buffer
	check(t, prreport.WriteSARIF(&wantSARIF, findings, nil, Version()))

	if tc.tamper {
		rewriteTraceFile(t, traceDir, fileFindings, func(v map[string]any) { v["verdict"] = decide.Pass.String() })
	}

	out := t.TempDir()
	sarifPath, sumPath := filepath.Join(out, "cerberus.sarif"), filepath.Join(out, "summary.md")

	if tc.sarifExists {
		writeTestFile(t, out, "cerberus.sarif", []byte(plantedSARIF))
	}

	if tc.priorSum != "" {
		writeTestFile(t, out, "summary.md", []byte(tc.priorSum))
	}

	var stdout bytes.Buffer

	got, err := Report(t.Context(), ReportOptions{Trace: traceDir, SARIF: sarifPath, Summary: sumPath}, &stdout)
	if !errors.Is(err, tc.wantErr) {
		t.Fatalf("Report error = %v, want %v", err, tc.wantErr)
	}

	gotSARIF, sarifOK := readOptional(t, sarifPath)
	gotSum, _ := readOptional(t, sumPath)

	if tc.wantErr != nil {
		checkNothingWritten(t, tc, stdout.String(), gotSARIF, sarifOK, gotSum)

		return
	}

	if got != tc.wantOutcome || outcome != tc.wantOutcome {
		t.Errorf("outcome = %v (trace %v), want %v", got, outcome, tc.wantOutcome)
	}

	if diff := cmp.Diff(wantStdout.String(), stdout.String()); diff != "" {
		t.Errorf("stdout differs from replay (-replay +report):\n%s", diff)
	}

	if diff := cmp.Diff(wantSARIF.String(), gotSARIF); diff != "" {
		t.Errorf("SARIF mismatch (-want +got):\n%s", diff)
	}

	wantSum := tc.priorSum + prreport.Summary(findings, nil, outcome, summaryLimit)
	if diff := cmp.Diff(wantSum, gotSum); diff != "" {
		t.Errorf("summary mismatch (-want +got):\n%s", diff)
	}
}

// checkNothingWritten: a Report that fails prints nothing, makes no SARIF
// file and leaves the summary as it was. A refused SARIF path keeps what was
// planted there.
func checkNothingWritten(t *testing.T, tc reportCase, stdout, gotSARIF string, sarifOK bool, gotSum string) {
	t.Helper()

	if stdout != "" {
		t.Errorf("Report printed %q on error", stdout)
	}

	want := ""
	if tc.sarifExists {
		want = plantedSARIF
	}

	if gotSARIF != want || sarifOK != tc.sarifExists {
		t.Errorf("SARIF file = %q (exists %v), want %q", gotSARIF, sarifOK, want)
	}

	if diff := cmp.Diff(tc.priorSum, gotSum); diff != "" {
		t.Errorf("summary file changed on error (-want +got):\n%s", diff)
	}
}

// TestReportWithoutOutputs: with no files asked for, Report is Replay.
func TestReportWithoutOutputs(t *testing.T) {
	t.Parallel()

	traceDir := reportTrace(t, agentRepo(t), review.SeverityMedium)

	var replayed, reported bytes.Buffer

	wantOutcome, err := Replay(t.Context(), traceDir, &replayed)
	check(t, err)

	gotOutcome, err := Report(t.Context(), ReportOptions{Trace: traceDir, SARIF: "", Summary: ""}, &reported)
	check(t, err)

	if gotOutcome != wantOutcome {
		t.Errorf("outcome = %v, want %v", gotOutcome, wantOutcome)
	}

	if diff := cmp.Diff(replayed.String(), reported.String()); diff != "" {
		t.Errorf("stdout differs from replay (-replay +report):\n%s", diff)
	}
}

// TestWriteOutputsRemovesSARIF: when the summary cannot be opened, the SARIF
// file this run created is removed, because the workflow uploads it under
// always() and a log from a failed run must not look like a result.
func TestWriteOutputsRemovesSARIF(t *testing.T) {
	t.Parallel()

	out := t.TempDir()
	sarifPath := filepath.Join(out, "cerberus.sarif")
	opt := ReportOptions{SARIF: sarifPath, Summary: filepath.Join(out, "missing", "summary.md")}

	if err := writeOutputs(opt, []byte("{}"), []byte("summary")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("writeOutputs error = %v, want fs.ErrNotExist", err)
	}

	if _, err := os.Lstat(sarifPath); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("SARIF file after a failed run: Lstat error = %v, want fs.ErrNotExist", err)
	}
}

// rewriteTraceFile decodes a trace file, lets mutate change it and writes it
// back.
func rewriteTraceFile(t *testing.T, traceDir, name string, mutate func(map[string]any)) {
	t.Helper()

	data, err := os.ReadFile(filepath.Join(traceDir, name))
	if err != nil {
		t.Fatal(err)
	}

	var v map[string]any
	check(t, json.Unmarshal(data, &v))
	mutate(v)
	check(t, os.Remove(filepath.Join(traceDir, name)))
	writeTestFile(t, traceDir, name, mustJSON(v))
}
