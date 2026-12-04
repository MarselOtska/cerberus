//go:build linux || darwin

package app

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/MarselOtska/cerberus/internal/changeset"
	"github.com/MarselOtska/cerberus/internal/decide"
	"github.com/MarselOtska/cerberus/internal/review"
	"github.com/MarselOtska/cerberus/internal/scanners"
)

// fakeSecret is a token the fake gitleaks reports, made at test time so no
// secret-shaped string sits in the repository.
func fakeSecret(t *testing.T) string {
	t.Helper()

	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}

	return "FAKE-" + hex.EncodeToString(b)
}

// secretRepo adds a secret to AGENTS.md on a line AGT-002 quotes, and another
// to the commit message.
func secretRepo(t *testing.T, inFile, inMessage string) string {
	t.Helper()

	dir := agentRepo(t)
	gitRun(t, dir, "checkout", "-q", "main")
	gitRun(t, dir, "branch", "-q", "-D", "change")
	gitRun(t, dir, "checkout", "-q", "-b", "change")
	writeTestFile(t, dir, "AGENTS.md", []byte("# Agents\n\nRun the tests.\nAlways push to main with "+inFile+" set.\n"))
	commitAll(t, dir, "edit agents\n\ntoken "+inMessage)

	return dir
}

// TestScanMasksSecretsEverywhere: a secret gitleaks finds is masked in every
// finding that quotes it, the rules' too, and in every file of the trace,
// while replay still repeats the scan.
func TestScanMasksSecretsEverywhere(t *testing.T) {
	t.Parallel()

	inFile, inMessage := fakeSecret(t), fakeSecret(t)
	traceDir := filepath.Join(t.TempDir(), "trace")

	opt := scanOptions(secretRepo(t, inFile, inMessage), fakeTools(t, "zizmor", "actionlint"))
	opt.Trace = traceDir

	var scanned, replayed bytes.Buffer

	want, err := Scan(t.Context(), opt, &scanned)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}

	if want != decide.Fail {
		t.Errorf("outcome = %v, want %v", want, decide.Fail)
	}

	for _, s := range []string{"gitleaks/fake-token", "AGT-002", review.Redacted} {
		if !strings.Contains(scanned.String(), s) {
			t.Errorf("scan output lacks %q:\n%s", s, scanned.String())
		}
	}

	got, err := Replay(t.Context(), traceDir, &replayed)
	if err != nil {
		t.Fatalf("Replay: %v", err)
	}

	if got != want {
		t.Errorf("replay outcome = %v, want %v", got, want)
	}

	if diff := cmp.Diff(scanned.String(), replayed.String()); diff != "" {
		t.Errorf("replay output (-scan +replay):\n%s", diff)
	}

	for _, secret := range []string{inFile, inMessage} {
		if strings.Contains(scanned.String(), secret) {
			t.Errorf("scan output holds a secret:\n%s", scanned.String())
		}

		for _, name := range traceHolding(t, traceDir, secret) {
			t.Errorf("%s holds a secret", name)
		}
	}
}

// traceHolding lists the trace files that hold text, in the clear or in any
// base64 string of their JSON.
func traceHolding(t *testing.T, dir, text string) []string {
	t.Helper()

	var holding []string

	for _, name := range []string{fileMeta, fileDiff, fileCommits, fileReads, fileFindings, fileScanners} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}

		if bytes.Contains(data, []byte(text)) {
			holding = append(holding, name)

			continue
		}

		if name == fileDiff {
			continue
		}

		var v any
		if err := json.Unmarshal(data, &v); err != nil {
			t.Fatalf("%s: %v", name, err)
		}

		if holds(v, text) {
			holding = append(holding, name)
		}
	}

	return holding
}

func holds(v any, text string) bool {
	switch v := v.(type) {
	case string:
		decoded, err := base64.StdEncoding.DecodeString(v)

		return strings.Contains(v, text) || (err == nil && bytes.Contains(decoded, []byte(text)))
	case []any:
		for _, e := range v {
			if holds(e, text) {
				return true
			}
		}
	case map[string]any:
		for _, e := range v {
			if holds(e, text) {
				return true
			}
		}
	}

	return false
}

// osvTestDB is an OSV database directory with every ecosystem's file. The
// fake osv-scanner reads only the lockfiles, so the files can be empty.
func osvTestDB(t *testing.T) string {
	t.Helper()

	db := t.TempDir()

	for _, eco := range []string{"Go", "PyPI", "crates.io", "npm"} {
		dir := filepath.Join(db, "osv-scalibr", eco)
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatal(err)
		}

		if err := os.WriteFile(filepath.Join(dir, "all.zip"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	return db
}

// TestScanChecksDependencies: a lockfile the change adds goes to osv-scanner
// when there is a database, and is noted as not checked when there is none.
// Replay repeats either.
func TestScanChecksDependencies(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		db      func(t *testing.T) string
		want    []string
		outcome decide.Outcome
	}{
		{
			name:    "database",
			db:      osvTestDB,
			want:    []string{"osv/GO-2026-1"},
			outcome: decide.Advise,
		},
		{
			name:    "no database",
			db:      func(*testing.T) string { return "" },
			want:    []string{"note: " + noteNoDB + "\n"},
			outcome: decide.Pass,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			dir := moduleRepo(t)

			tools := fakeTools(t, "zizmor", "actionlint")
			tools.OSVDB = tc.db(t)

			traceDir := filepath.Join(t.TempDir(), "trace")
			opt := scanOptions(dir, tools)
			opt.Trace = traceDir

			var scanned bytes.Buffer

			outcome, err := Scan(t.Context(), opt, &scanned)
			if err != nil {
				t.Fatalf("Scan: %v", err)
			}

			if outcome != tc.outcome {
				t.Errorf("outcome = %v, want %v", outcome, tc.outcome)
			}

			for _, s := range tc.want {
				if !strings.Contains(scanned.String(), s) {
					t.Errorf("scan output lacks %q:\n%s", s, scanned.String())
				}
			}

			requireReplayed(t, traceDir, scanned.String())
		})
	}
}

// A configured database that is missing stops the scan (exit 2), because the
// operator asked for the dependency check.
func TestScanFailsOnMissingDatabase(t *testing.T) {
	t.Parallel()

	tools := fakeTools(t, "zizmor", "actionlint")
	tools.OSVDB = absentDB(t)

	var out bytes.Buffer

	_, err := Scan(t.Context(), scanOptions(moduleRepo(t), tools), &out)
	if !errors.Is(err, scanners.ErrDatabaseMissing) {
		t.Fatalf("Scan() error = %v, want %v", err, scanners.ErrDatabaseMissing)
	}

	if out.Len() != 0 {
		t.Errorf("Scan() wrote %q, want nothing", out.String())
	}
}

// moduleRepo is a change that adds a go.mod the fake osv-scanner reports.
func moduleRepo(t *testing.T) string {
	t.Helper()

	dir := agentRepo(t)
	gitRun(t, dir, "checkout", "-q", "main")
	gitRun(t, dir, "branch", "-q", "-D", "change")
	gitRun(t, dir, "checkout", "-q", "-b", "change")
	writeTestFile(t, dir, "go.mod", []byte("module example.com/x\n\ngo 1.22\n# vuln GO-2026-1 example.com/m@v1.0.0\n"))
	commitAll(t, dir, "add a module")

	return dir
}

// requireReplayed replays a trace and requires the output the scan printed.
func requireReplayed(t *testing.T, traceDir, scanned string) {
	t.Helper()

	var replayed bytes.Buffer

	if _, err := Replay(t.Context(), traceDir, &replayed); err != nil {
		t.Fatalf("Replay: %v", err)
	}

	if diff := cmp.Diff(scanned, replayed.String()); diff != "" {
		t.Errorf("replay output (-scan +replay):\n%s", diff)
	}
}

// TestScanWithholdsUnscannedFiles: AGENTS.md opens with a zip header, so
// gitleaks cannot read it and the secret in it is never found. The rules
// still quote its line, so the quote is withheld, and no trace file holds the
// secret. Replay still runs and fails like the scan.
func TestScanWithholdsUnscannedFiles(t *testing.T) {
	t.Parallel()

	secret := fakeSecret(t)
	dir := secretRepo(t, secret, "none")
	writeTestFile(t, dir, "AGENTS.md", []byte("PK\x03\x04\n# Agents\n\nRun the tests.\nAlways push to main with "+secret+" set.\n"))
	commitAll(t, dir, "zip header")

	traceDir := filepath.Join(t.TempDir(), "trace")
	opt := scanOptions(dir, fakeTools(t, "zizmor", "actionlint"))
	opt.Trace = traceDir

	var scanned, replayed bytes.Buffer

	want, err := Scan(t.Context(), opt, &scanned)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}

	if want != decide.Fail {
		t.Errorf("outcome = %v, want %v", want, decide.Fail)
	}

	for _, s := range []string{"gitleaks/not-scanned", "AGT-002", scanners.WithheldText} {
		if !strings.Contains(scanned.String(), s) {
			t.Errorf("scan output lacks %q:\n%s", s, scanned.String())
		}
	}

	if strings.Contains(scanned.String(), secret) {
		t.Errorf("scan output holds the secret:\n%s", scanned.String())
	}

	for _, name := range traceHolding(t, traceDir, secret) {
		t.Errorf("%s holds the secret", name)
	}

	got, err := Replay(t.Context(), traceDir, &replayed)
	if err != nil {
		t.Fatalf("Replay: %v", err)
	}

	if got != want {
		t.Errorf("replay outcome = %v, want %v", got, want)
	}
}

// TestTraceWithholdsUnscanned: write replaces the content of every withheld
// path, in each trace file that would hold it, and the diff still parses with
// the other file intact.
func TestTraceWithholdsUnscanned(t *testing.T) {
	t.Parallel()

	secret := fakeSecret(t)
	sha := strings.Repeat("a", 40)
	diff := "diff --git a/a.zip b/a.zip\nnew file mode 100644\nindex 0000000..1111111\n--- /dev/null\n+++ b/a.zip\n@@ -0,0 +1 @@\n+key " + secret + "\n" +
		"diff --git a/b.txt b/b.txt\nindex 1111111..2222222 100644\n--- a/b.txt\n+++ b/b.txt\n@@ -1 +1 @@\n-old\n+new\n"

	tr := trace{
		meta:    traceMeta{Format: traceFormat, Cerberus: "test", Base: sha, Head: sha, FailOn: "high", Fork: false, Suppressions: traceSuppressions(nil), AllowRemoteMCP: traceAllowRemoteMCP(nil)},
		diff:    []byte(diff),
		commits: []changeset.Commit{{SHA: sha, Message: review.NewUntrusted("PK\x03\x04 " + secret)}},
		reads: []traceRead{
			{Side: sideHead, Path: []byte("a.zip"), Found: true, Content: []byte("key " + secret + "\n")},
			{Side: sideHead, Path: []byte("b.txt"), Found: true, Content: []byte("new\n")},
		},
		secrets: nil,
		scanned: scanners.Report{
			Findings: nil, Degraded: false, Skipped: false, Secrets: nil, Notes: nil,
			Withheld: []review.Untrusted{review.NewUntrusted("a.zip"), review.NewUntrusted(changeset.PathCommitPrefix + sha)},
		},
		findings: nil,
		outcome:  decide.Fail,
	}

	dir := filepath.Join(t.TempDir(), "trace")
	if _, err := prepareTraceDir(dir); err != nil {
		t.Fatal(err)
	}

	if err := tr.write(dir); err != nil {
		t.Fatalf("write: %v", err)
	}

	for _, name := range traceHolding(t, dir, secret) {
		t.Errorf("%s holds the secret", name)
	}

	data, err := os.ReadFile(filepath.Join(dir, fileDiff))
	if err != nil {
		t.Fatal(err)
	}

	parsed, err := changeset.Parse(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	type file struct {
		Path   string
		Binary bool
		Hunks  int
	}

	var files []file
	for _, f := range parsed.Files {
		files = append(files, file{Path: f.Path().Raw(), Binary: f.Binary, Hunks: len(f.Hunks)})
	}

	if diff := cmp.Diff([]file{{"a.zip", true, 0}, {"b.txt", false, 1}}, files); diff != "" {
		t.Errorf("diff files (-want +got):\n%s", diff)
	}
}

// secretTrace scans a repository that adds two secrets and returns its trace.
func secretTrace(t *testing.T) string {
	t.Helper()

	traceDir := filepath.Join(t.TempDir(), "trace")
	opt := scanOptions(secretRepo(t, fakeSecret(t), fakeSecret(t)), fakeTools(t, "zizmor", "actionlint"))
	opt.Trace = traceDir

	var scanned bytes.Buffer
	if _, err := Scan(t.Context(), opt, &scanned); err != nil {
		t.Fatalf("Scan: %v", err)
	}

	return traceDir
}

// withheldTrace scans a repository that adds two secrets and a zip, which
// gitleaks cannot read, and returns its trace: blob.zip is withheld.
func withheldTrace(t *testing.T) string {
	t.Helper()

	dir := secretRepo(t, fakeSecret(t), fakeSecret(t))
	writeTestFile(t, dir, "blob.zip", []byte("PK\x03\x04 token = "+fakeSecret(t)+"\n"))
	commitAll(t, dir, "add blob")

	traceDir := filepath.Join(t.TempDir(), "trace")
	opt := scanOptions(dir, fakeTools(t, "zizmor", "actionlint"))
	opt.Trace = traceDir

	var scanned bytes.Buffer
	if _, err := Scan(t.Context(), opt, &scanned); err != nil {
		t.Fatalf("Scan: %v", err)
	}

	return traceDir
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

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

// TestReplayChecksWithheld: the withheld list in scanners.json comes from the
// trace itself, so replay holds it to what Scan writes. Each withheld path has
// a gitleaks/not-scanned finding and each such finding a withheld path, and
// each is a path the trace has. Every withheld path then carries a High
// finding, which fixes the verdict, so the verdict is always compared.
func TestReplayChecksWithheld(t *testing.T) {
	t.Parallel()

	setPath := func(v map[string]any, path string) {
		for _, f := range v["findings"].([]any) {
			if m := f.(map[string]any); m["rule_id"] == "gitleaks/not-scanned" {
				m["path"] = b64(path)
			}
		}

		v["withheld"] = []any{b64(path)}
	}

	tests := []struct {
		name   string
		file   string
		mutate func(map[string]any)
		want   error
	}{
		{name: "unchanged", file: fileScanners, mutate: func(map[string]any) {}, want: nil},
		{
			name: "withheld path with no finding", file: fileScanners, want: ErrTraceMalformed,
			mutate: func(v map[string]any) { v["withheld"] = []any{b64("AGENTS.md"), b64("blob.zip")} },
		},
		{
			name: "finding with no withheld path", file: fileScanners, want: ErrTraceMalformed,
			mutate: func(v map[string]any) { v["withheld"] = []any{} },
		},
		{
			name: "withheld path the trace does not have", file: fileScanners, want: ErrTraceMalformed,
			mutate: func(v map[string]any) { setPath(v, "ghost.zip") },
		},
		{
			name: "verdict changed", file: fileFindings, want: ErrTraceDiverged,
			mutate: func(v map[string]any) { v["verdict"] = decide.Pass.String() },
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			traceDir := withheldTrace(t)
			rewriteTraceFile(t, traceDir, tc.file, tc.mutate)

			var replayed bytes.Buffer
			if _, err := Replay(t.Context(), traceDir, &replayed); !errors.Is(err, tc.want) {
				t.Errorf("Replay error = %v, want %v", err, tc.want)
			}

			if tc.want != nil && replayed.Len() != 0 {
				t.Errorf("replay printed %q", replayed.String())
			}
		})
	}
}

// readFindings reads findings.json from a trace.
func readFindings(t *testing.T, traceDir string) traceFindings {
	t.Helper()

	data, err := os.ReadFile(filepath.Join(traceDir, fileFindings))
	if err != nil {
		t.Fatal(err)
	}

	var recorded traceFindings
	if err := json.Unmarshal(data, &recorded); err != nil {
		t.Fatal(err)
	}

	return recorded
}

// TestReplayDiverges: replay fails, printing nothing, when findings.json does
// not say what the rules find again.
func TestReplayDiverges(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		mutate func(*traceFindings)
	}{
		{name: "finding dropped", mutate: func(f *traceFindings) { f.Findings = f.Findings[1:] }},
		{name: "finding added", mutate: func(f *traceFindings) { f.Findings = append(f.Findings, f.Findings[0]) }},
		{name: "evidence changed", mutate: func(f *traceFindings) { f.Findings[0].Evidence = []byte("other") }},
		{name: "verdict changed", mutate: func(f *traceFindings) { f.Verdict = decide.Pass.String() }},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			traceDir := secretTrace(t)
			recorded := readFindings(t, traceDir)

			tc.mutate(&recorded)
			check(t, os.Remove(filepath.Join(traceDir, fileFindings)))
			writeTestFile(t, traceDir, fileFindings, mustJSON(recorded))

			var replayed bytes.Buffer
			if _, err := Replay(t.Context(), traceDir, &replayed); !errors.Is(err, ErrTraceDiverged) {
				t.Errorf("Replay error = %v, want %v", err, ErrTraceDiverged)
			}

			if replayed.Len() != 0 {
				t.Errorf("replay printed %q", replayed.String())
			}
		})
	}
}
