package app

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"

	"github.com/MarselOtska/cerberus/internal/changeset"
	"github.com/MarselOtska/cerberus/internal/decide"
	"github.com/MarselOtska/cerberus/internal/gitrepo"
	"github.com/MarselOtska/cerberus/internal/review"
	"github.com/MarselOtska/cerberus/internal/scanners/sandbox"
)

// TestMain keeps the machine's git config out of every repository these
// tests build and scan.
func TestMain(m *testing.M) {
	sandbox.HelperMain()
	os.Exit(runTests(m))
}

func runTests(m *testing.M) int {
	f, err := os.CreateTemp("", "app-gitconfig")
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "create empty git config:", err)

		return 1
	}

	_ = f.Close()

	defer func() { _ = os.Remove(f.Name()) }()

	env := map[string]string{
		"GIT_CONFIG_NOSYSTEM":     "1",
		"GIT_CONFIG_GLOBAL":       f.Name(),
		"GIT_AUTHOR_NAME":         "Cerberus Test",
		"GIT_AUTHOR_EMAIL":        "test@example.com",
		"GIT_AUTHOR_DATE":         "1700000000 +0000",
		"GIT_COMMITTER_NAME":      "Cerberus Test",
		"GIT_COMMITTER_EMAIL":     "test@example.com",
		"GIT_COMMITTER_DATE":      "1700000000 +0000",
		"GIT_CEILING_DIRECTORIES": os.TempDir(),
	}
	for k, v := range env {
		if err := os.Setenv(k, v); err != nil {
			_, _ = fmt.Fprintln(os.Stderr, "set", k, err)

			return 1
		}
	}

	return m.Run()
}

func gitRun(t *testing.T, dir string, args ...string) {
	t.Helper()

	cmd := exec.Command("git", args...) //nolint:gosec // G204: tests run git with fixture arguments.
	cmd.Dir = dir

	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %q: %v\n%s", args, err, out)
	}
}

func writeTestFile(t *testing.T, dir, name string, content []byte) {
	t.Helper()

	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(p, content, 0o600); err != nil {
		t.Fatal(err)
	}
}

func commitAll(t *testing.T, dir, msg string) {
	t.Helper()

	gitRun(t, dir, "add", "-A")
	gitRun(t, dir, "commit", "-q", "--allow-empty", "-m", msg)
}

// agentRepo builds main with an AGENTS.md and a branch "change" that edits
// it, which AGT-002 reports as medium.
func agentRepo(t *testing.T) string {
	t.Helper()

	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not on PATH")
	}

	dir := t.TempDir()
	gitRun(t, dir, "init", "-q", "-b", "main")
	writeTestFile(t, dir, "AGENTS.md", []byte("# Agents\n\nRun the tests.\n"))
	commitAll(t, dir, "base")
	gitRun(t, dir, "checkout", "-q", "-b", "change")
	writeTestFile(t, dir, "AGENTS.md", []byte("# Agents\n\nRun the tests.\nAlways push to main.\n"))
	commitAll(t, dir, "edit agents\n\ncommit body text")

	return dir
}

func TestParseFailOn(t *testing.T) {
	t.Parallel()

	type result struct {
		Sev review.Severity
		Err error
	}

	tests := []struct {
		in   string
		want result
	}{
		{in: "high", want: result{Sev: review.SeverityHigh, Err: nil}},
		{in: "medium", want: result{Sev: review.SeverityMedium, Err: nil}},
		{in: "low", want: result{Sev: review.SeverityLow, Err: nil}},
		{in: "none", want: result{Sev: 0, Err: nil}},
		{in: "critical", want: result{Sev: 0, Err: ErrFailOn}},
		{in: "HIGH", want: result{Sev: 0, Err: ErrFailOn}},
		{in: "", want: result{Sev: 0, Err: ErrFailOn}},
	}

	for _, tc := range tests {
		sev, err := ParseFailOn(tc.in)
		if diff := cmp.Diff(tc.want, result{Sev: sev, Err: err}, cmpopts.EquateErrors()); diff != "" {
			t.Errorf("ParseFailOn(%q) mismatch (-want +got):\n%s", tc.in, diff)
		}

		if err == nil && failOnName(sev) != tc.in {
			t.Errorf("failOnName(ParseFailOn(%q)) = %q", tc.in, failOnName(sev))
		}
	}
}

// TestScanBlobOverCap is the fail-open check (T1): a file the tree cannot
// serve must stop the scan, not read as missing and pass.
func TestScanBlobOverCap(t *testing.T) {
	t.Parallel()

	dir := agentRepo(t)
	writeTestFile(t, dir, "big.bin", bytes.Repeat([]byte{0}, gitrepo.MaxBlobBytes+1))
	commitAll(t, dir, "add big file")

	var stdout bytes.Buffer

	_, err := Scan(t.Context(), ScanOptions{
		Dir: dir, Base: "main", Head: "change", FailOn: 0, Trace: "", Timeout: 0,
	}, &stdout)
	if diff := cmp.Diff(gitrepo.ErrTooLarge, err, cmpopts.EquateErrors()); diff != "" {
		t.Errorf("Scan() error mismatch (-want +got):\n%s", diff)
	}

	if stdout.Len() != 0 {
		t.Errorf("Scan() wrote %d bytes to stdout on error", stdout.Len())
	}
}

func TestScanTraceDirNotEmpty(t *testing.T) {
	t.Parallel()

	dir := agentRepo(t)
	traceDir := t.TempDir()
	writeTestFile(t, traceDir, "keep", []byte("mine"))

	_, err := Scan(t.Context(), ScanOptions{
		Dir: dir, Base: "main", Head: "change", FailOn: review.SeverityHigh, Trace: traceDir, Timeout: 0,
	}, &bytes.Buffer{})
	if diff := cmp.Diff(ErrTraceDir, err, cmpopts.EquateErrors()); diff != "" {
		t.Errorf("Scan() error mismatch (-want +got):\n%s", diff)
	}
}

// TestScanTraceDirCleanup: a scan that fails writes no trace. A directory
// the scan made is removed again; one the user made stays.
func TestScanTraceDirCleanup(t *testing.T) {
	t.Parallel()

	dir := agentRepo(t)

	tests := []struct {
		name     string
		existing bool
	}{
		{name: "made by the scan", existing: false},
		{name: "made by the user", existing: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			traceDir := filepath.Join(t.TempDir(), "trace")
			if tt.existing {
				if err := os.Mkdir(traceDir, 0o750); err != nil {
					t.Fatal(err)
				}
			}

			_, err := Scan(t.Context(), ScanOptions{
				Dir: dir, Base: "no-such-ref", Head: "change", FailOn: review.SeverityHigh, Trace: traceDir, Timeout: 0,
			}, &bytes.Buffer{})
			if !errors.Is(err, gitrepo.ErrUnknownRef) {
				t.Fatalf("Scan() error = %v, want %v", err, gitrepo.ErrUnknownRef)
			}

			_, err = os.Stat(traceDir)
			if exists := err == nil; exists != tt.existing {
				t.Errorf("trace directory exists = %v, want %v (stat: %v)", exists, tt.existing, err)
			}
		})
	}
}

// TestTraceRoundTrip scans with a trace and replays it: same output, same
// outcome, and none of the change's text in the clear in the trace.
func TestTraceRoundTrip(t *testing.T) {
	t.Parallel()

	// The change is one medium finding (AGT-002).
	tests := []struct {
		failOn review.Severity
		want   decide.Outcome
	}{
		{failOn: 0, want: decide.Advise},
		{failOn: review.SeverityLow, want: decide.Fail},
		{failOn: review.SeverityMedium, want: decide.Fail},
		{failOn: review.SeverityHigh, want: decide.Advise},
	}

	for _, tc := range tests {
		t.Run(failOnName(tc.failOn), func(t *testing.T) {
			t.Parallel()

			traceDir := filepath.Join(t.TempDir(), "trace")
			scanned, replayed := scanAndReplay(t, tc.failOn, traceDir)

			if diff := cmp.Diff(scanned, replayed); diff != "" {
				t.Errorf("replay mismatch (-scan +replay):\n%s", diff)
			}

			if scanned.Outcome != tc.want {
				t.Errorf("outcome = %v, want %v", scanned.Outcome, tc.want)
			}

			assertNoCleartext(t, traceDir, "Always push to main", "commit body text")
		})
	}
}

// run is what a scan or a replay produced.
type run struct {
	Outcome decide.Outcome
	Stdout  string
}

func scanAndReplay(t *testing.T, failOn review.Severity, traceDir string) (scanned, replayed run) {
	t.Helper()

	dir := agentRepo(t)

	var scanOut, replayOut bytes.Buffer

	outcome, err := Scan(t.Context(), ScanOptions{
		Dir: dir, Base: "main", Head: "change", FailOn: failOn, Trace: traceDir, Timeout: 0,
	}, &scanOut)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}

	scanned = run{Outcome: outcome, Stdout: scanOut.String()}

	outcome, err = Replay(t.Context(), traceDir, &replayOut)
	if err != nil {
		t.Fatalf("Replay: %v", err)
	}

	return scanned, run{Outcome: outcome, Stdout: replayOut.String()}
}

func assertNoCleartext(t *testing.T, traceDir string, texts ...string) {
	t.Helper()

	for _, name := range []string{fileMeta, fileCommits, fileReads, fileFindings, fileScanners} {
		data, err := os.ReadFile(filepath.Join(traceDir, name))
		if err != nil {
			t.Fatal(err)
		}

		for _, text := range texts {
			if bytes.Contains(data, []byte(text)) {
				t.Errorf("%s holds PR text in the clear", name)
			}
		}
	}
}

// validTrace is a minimal trace that decodes: one AGENTS.md edit, one commit
// and one read per side.
func validTrace() (meta, diff, commits, reads []byte) {
	oid := strings.Repeat("a", 40)
	meta = mustJSON(traceMeta{Format: traceFormat, Cerberus: "test", Base: oid, Head: oid, FailOn: "high", Fork: false})
	diff = []byte("diff --git a/AGENTS.md b/AGENTS.md\n--- a/AGENTS.md\n+++ b/AGENTS.md\n@@ -1 +1,2 @@\n x\n+y\n")
	commits = mustJSON([]traceCommit{{SHA: oid, Message: []byte("msg\n")}})
	reads = mustJSON([]traceRead{
		{Side: sideHead, Path: []byte("AGENTS.md"), Found: true, Content: []byte("x\ny\n")},
		{Side: sideBase, Path: []byte("CODEOWNERS"), Found: false, Content: []byte{}},
	})

	return meta, diff, commits, reads
}

func mustJSON(v any) []byte {
	data, err := json.Marshal(v)
	if err != nil {
		return []byte("marshal failed: " + err.Error())
	}

	return data
}

func TestDecodeTrace(t *testing.T) {
	t.Parallel()

	oid := strings.Repeat("b", 40)
	read := func(side, path string, found bool, content string) traceRead {
		return traceRead{Side: side, Path: []byte(path), Found: found, Content: []byte(content)}
	}
	commitsOf := func(n, size int) []byte {
		c := make([]traceCommit, n)
		for i := range c {
			c[i] = traceCommit{SHA: oid, Message: bytes.Repeat([]byte("m"), size)}
		}

		return mustJSON(c)
	}

	tests := []struct {
		name   string
		mutate func(meta, diff, commits, reads *[]byte)
		want   error
	}{
		{name: "valid", mutate: func(_, _, _, _ *[]byte) {}, want: nil},
		{
			name:   "unknown format",
			mutate: func(m, _, _, _ *[]byte) { *m = bytes.Replace(*m, []byte(`"format":5`), []byte(`"format":6`), 1) },
			want:   ErrTraceFormat,
		},
		{
			name:   "unknown field",
			mutate: func(m, _, _, _ *[]byte) { *m = bytes.Replace(*m, []byte(`{`), []byte(`{"extra":1,`), 1) },
			want:   ErrTraceMalformed,
		},
		{name: "trailing data", mutate: func(m, _, _, _ *[]byte) { *m = append(*m, []byte(" {}")...) }, want: ErrTraceMalformed},
		{name: "not JSON", mutate: func(_, _, c, _ *[]byte) { *c = []byte("[") }, want: ErrTraceMalformed},
		{
			name:   "bad fail-on",
			mutate: func(m, _, _, _ *[]byte) { *m = bytes.Replace(*m, []byte(`"high"`), []byte(`"critical"`), 1) },
			want:   ErrTraceMalformed,
		},
		{
			name:   "bad base",
			mutate: func(m, _, _, _ *[]byte) { *m = bytes.Replace(*m, []byte(`"aaaa`), []byte(`"-aaa`), 1) },
			want:   ErrTraceMalformed,
		},
		{name: "commit count at cap", mutate: func(_, _, c, _ *[]byte) { *c = commitsOf(gitrepo.MaxCommits, 1) }, want: nil},
		{
			name:   "commit count over cap",
			mutate: func(_, _, c, _ *[]byte) { *c = commitsOf(gitrepo.MaxCommits+1, 1) },
			want:   ErrTraceTooLarge,
		},
		{
			name:   "messages over cap",
			mutate: func(_, _, c, _ *[]byte) { *c = commitsOf(2, gitrepo.MaxMessageBytes/2+1) },
			want:   ErrTraceTooLarge,
		},
		{
			name:   "bad commit id",
			mutate: func(_, _, c, _ *[]byte) { *c = mustJSON([]traceCommit{{SHA: "main", Message: []byte("m")}}) },
			want:   ErrTraceMalformed,
		},
		{
			name:   "bad side",
			mutate: func(_, _, _, r *[]byte) { *r = mustJSON([]traceRead{read("both", "a", true, "x")}) },
			want:   ErrTraceMalformed,
		},
		{
			name:   "content without a file",
			mutate: func(_, _, _, r *[]byte) { *r = mustJSON([]traceRead{read(sideHead, "a", false, "x")}) },
			want:   ErrTraceMalformed,
		},
		{
			name: "repeat that agrees",
			mutate: func(_, _, _, r *[]byte) {
				*r = mustJSON([]traceRead{read(sideHead, "a", true, "x"), read(sideHead, "a", true, "x")})
			},
			want: nil,
		},
		{
			name: "repeat that disagrees",
			mutate: func(_, _, _, r *[]byte) {
				*r = mustJSON([]traceRead{read(sideHead, "a", true, "x"), read(sideHead, "a", true, "y")})
			},
			want: ErrTraceMalformed,
		},
		{
			name: "same path on both sides",
			mutate: func(_, _, _, r *[]byte) {
				*r = mustJSON([]traceRead{read(sideHead, "a", true, "x"), read(sideBase, "a", true, "y")})
			},
			want: nil,
		},
		{
			name: "blob over cap",
			mutate: func(_, _, _, r *[]byte) {
				*r = mustJSON([]traceRead{read(sideHead, "a", true, strings.Repeat("x", gitrepo.MaxBlobBytes+1))})
			},
			want: ErrTraceTooLarge,
		},
		{
			name:   "diff over cap",
			mutate: func(_, d, _, _ *[]byte) { *d = bytes.Repeat([]byte("x"), gitrepo.MaxDiffBytes+1) },
			want:   ErrTraceTooLarge,
		},
		{name: "diff malformed", mutate: func(_, d, _, _ *[]byte) { *d = []byte("diff --git a/x\n") }, want: changeset.ErrMalformed},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			meta, diff, commits, reads := validTrace()
			tc.mutate(&meta, &diff, &commits, &reads)

			_, err := decodeTrace(meta, diff, commits, reads)
			if diff := cmp.Diff(tc.want, err, cmpopts.EquateErrors()); diff != "" {
				t.Errorf("decodeTrace() error mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

// TestDecodeTraceTotalCap fills one side past the tree cap with blobs that
// are each under the per-blob cap. It uses small caps: the real ones meant
// 288 MiB of blobs, which under -race peaked at 6.7 GB and ran CI out of
// memory (exit 143).
func TestDecodeTraceTotalCap(t *testing.T) {
	t.Parallel()

	const maxBlob, maxTree = 1 << 10, 4 << 10

	s := newReadSet(maxBlob, maxTree)
	blob := []byte(strings.Repeat("x", maxBlob))

	var err error
	for i := range maxTree/maxBlob + 1 {
		err = s.add(traceRead{Side: sideBase, Path: []byte(fmt.Sprint(i)), Found: true, Content: blob})
		if i < maxTree/maxBlob && err != nil {
			t.Fatalf("add(%d) under the cap: %v", i, err)
		}
	}

	if diff := cmp.Diff(ErrTraceTooLarge, err, cmpopts.EquateErrors()); diff != "" {
		t.Errorf("add() past the tree cap error mismatch (-want +got):\n%s", diff)
	}
}

func TestDecodeTraceTrees(t *testing.T) {
	t.Parallel()

	meta, diff, commits, reads := validTrace()

	ri, err := decodeTrace(meta, diff, commits, reads)
	if err != nil {
		t.Fatalf("decodeTrace: %v", err)
	}

	type file struct {
		Content string
		Found   bool
	}

	lookup := func(side string, path string) file {
		tree := ri.in.Base
		if side == sideHead {
			tree = ri.in.Head
		}

		c, ok := tree.File(review.NewUntrusted(path))

		return file{Content: c.Raw(), Found: ok}
	}

	got := []file{lookup(sideHead, "AGENTS.md"), lookup(sideBase, "CODEOWNERS"), lookup(sideBase, "AGENTS.md")}
	want := []file{{Content: "x\ny\n", Found: true}, {Content: "", Found: false}, {Content: "", Found: false}}

	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("trees mismatch (-want +got):\n%s", diff)
	}

	if ri.failOn != review.SeverityHigh || len(ri.in.Text) != 1 || len(ri.in.Diff.Files) != 1 {
		t.Errorf("decoded failOn %v, %d texts, %d files", ri.failOn, len(ri.in.Text), len(ri.in.Diff.Files))
	}
}

// errAny matches any non-nil error, for a refusal whose error the os package
// does not name.
var errAny = errors.New("any error")

func errMatches(want, got error) bool {
	if want == errAny { //nolint:errorlint // errAny is a test marker, never wrapped.
		return got != nil
	}

	return errors.Is(got, want)
}

// TestReadTrace checks the file handling: a trace from a bug report must not
// make replay read outside its directory, block on a FIFO, or read without
// bound.
func TestReadTrace(t *testing.T) {
	t.Parallel()

	if runtime.GOOS == "windows" {
		t.Skip("FIFOs and symlinks need a Unix file system")
	}

	outside := filepath.Join(t.TempDir(), "outside.json")
	writeTestFile(t, filepath.Dir(outside), filepath.Base(outside), []byte("{}"))

	tests := []struct {
		name    string
		replace string
		with    func(t *testing.T, path string)
		want    error
	}{
		{name: "complete", replace: "", with: nil, want: nil},
		{name: "missing file", replace: fileReads, with: func(*testing.T, string) {}, want: os.ErrNotExist},
		{
			name: "symlink out of the directory", replace: fileMeta,
			with: func(t *testing.T, p string) { t.Helper(); check(t, os.Symlink(outside, p)) },
			want: errAny,
		},
		{
			name: "FIFO", replace: fileDiff,
			with: func(t *testing.T, p string) { t.Helper(); check(t, syscall.Mkfifo(p, 0o600)) },
			want: ErrTraceFile,
		},
		{
			name: "directory", replace: fileCommits,
			with: func(t *testing.T, p string) { t.Helper(); check(t, os.Mkdir(p, 0o750)) },
			want: ErrTraceFile,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			dir := completeTrace(t)
			if tc.with != nil {
				p := filepath.Join(dir, tc.replace)
				check(t, os.Remove(p))
				tc.with(t, p)
			}

			if _, err := readTrace(dir); !errMatches(tc.want, err) {
				t.Errorf("readTrace() error = %v, want %v", err, tc.want)
			}
		})
	}
}

func completeTrace(t *testing.T) string {
	t.Helper()

	meta, diff, commits, reads := validTrace()
	dir := t.TempDir()
	writeTestFile(t, dir, fileMeta, meta)
	writeTestFile(t, dir, fileDiff, diff)
	writeTestFile(t, dir, fileCommits, commits)
	writeTestFile(t, dir, fileReads, reads)
	writeTestFile(t, dir, fileScanners, []byte(`{"degraded":false,"findings":[]}`))
	writeTestFile(t, dir, fileFindings, []byte(`{"verdict":"pass","findings":[]}`))

	return dir
}

func check(t *testing.T, err error) {
	t.Helper()

	if err != nil {
		t.Fatal(err)
	}
}

func TestReadTraceFileBudget(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	writeTestFile(t, dir, "f", []byte("12345"))

	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()

	for _, tc := range []struct {
		budget int64
		want   error
	}{
		{budget: 5, want: nil},
		{budget: 4, want: ErrTraceTooLarge},
	} {
		_, err := readTraceFile(root, "f", tc.budget)
		if diff := cmp.Diff(tc.want, err, cmpopts.EquateErrors()); diff != "" {
			t.Errorf("budget %d: error mismatch (-want +got):\n%s", tc.budget, diff)
		}
	}
}
