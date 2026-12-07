//go:build linux || darwin

package scanners

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"go.uber.org/goleak"

	"github.com/MarselOtska/cerberus/internal/render"
	"github.com/MarselOtska/cerberus/internal/review"
	"github.com/MarselOtska/cerberus/internal/scanners/sandbox"
)

// TestMain runs the sandbox helper first: the sandbox re-executes this binary.
func TestMain(m *testing.M) {
	sandbox.HelperMain()
	goleak.VerifyTestMain(m)
}

const (
	workflowPath = ".github/workflows/ci.yml"

	// workflowText has the lines the fake scanners report: 5 and 9.
	workflowText = `name: ci
on: push
jobs:
  a:
    permissions: write-all
    runs-on: ubuntu-24.04
    steps:
      - run: echo one
      - run: echo two
`
)

// mapTree is a commit held in memory.
type mapTree map[string]string

func (m mapTree) File(p review.Untrusted) (review.Untrusted, bool) {
	content, ok := m[p.Raw()]

	return review.NewUntrusted(content), ok
}

func bin(t *testing.T, name string) string {
	t.Helper()

	path, err := filepath.Abs(filepath.Join("testdata", "bin", name))
	if err != nil {
		t.Fatal(err)
	}

	return path
}

func changed(paths ...string) []review.Untrusted {
	out := make([]review.Untrusted, 0, len(paths))
	for _, p := range paths {
		out = append(out, review.NewUntrusted(p))
	}

	return out
}

func input() Input {
	return Input{Changed: changed(workflowPath), Renames: nil, Base: mapTree{}, Head: mapTree{workflowPath: workflowText}}
}

func TestRunFindings(t *testing.T) {
	t.Parallel()

	tools := Tools{Gitleaks: bin(t, "gitleaks-clean"), Zizmor: bin(t, "zizmor"), Actionlint: bin(t, "actionlint"), Timeout: 30 * time.Second}

	got, err := Run(context.Background(), tools, input())
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}

	type row struct {
		Rule     string
		Severity review.Severity
		Path     string
		Line     int
		Evidence string
	}

	rows := make([]row, 0, len(got.Findings))
	for _, f := range got.Findings {
		rows = append(rows, row{f.RuleID, f.Severity, f.Path.Raw(), f.Line, f.Evidence.Raw()})
	}

	want := []row{
		{"zizmor/excessive-permissions", review.SeverityHigh, workflowPath, 5, "permissions: write-all"},
		{"actionlint/expression", review.SeverityMedium, workflowPath, 9, "- run: echo two"},
	}
	if diff := cmp.Diff(want, rows); diff != "" {
		t.Errorf("findings (-want +got):\n%s", diff)
	}
}

// The evidence is the pull request's own line, so it must be inert on a terminal.
func TestRunOutputIsInertWhenRendered(t *testing.T) {
	t.Parallel()

	tools := Tools{Gitleaks: bin(t, "gitleaks-clean"), Zizmor: bin(t, "zizmor"), Actionlint: bin(t, "clean"), Timeout: 30 * time.Second}

	in := input()
	in.Head = mapTree{workflowPath: strings.Replace(workflowText, "write-all", "write\x1b[2Jall", 1)}

	got, err := Run(context.Background(), tools, in)
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}

	if len(got.Findings) != 1 || !strings.Contains(got.Findings[0].Evidence.Raw(), "\x1b") {
		t.Fatalf("the fixture must carry an escape into the evidence: %d findings", len(got.Findings))
	}

	var out bytes.Buffer
	if err := render.Terminal(&out, got.Findings); err != nil {
		t.Fatal(err)
	}

	if bytes.IndexByte(out.Bytes(), 0x1b) >= 0 {
		t.Errorf("rendered output holds a raw escape: %q", out.String())
	}
}

func TestRunFailsClosed(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		zizmor     string
		actionlint string
		timeout    time.Duration
		want       error
	}{
		{name: "zizmor unexpected exit", zizmor: "exit3", actionlint: "clean", want: ErrScannerFailed},
		{name: "zizmor exit 1 with output", zizmor: "silent-exit1", actionlint: "clean", want: ErrScannerFailed},
		{name: "actionlint unexpected exit", zizmor: "clean-zizmor", actionlint: "exit3", want: ErrScannerFailed},
		{name: "zizmor garbage", zizmor: "garbage", actionlint: "clean", want: ErrMalformedOutput},
		{name: "zizmor prints the wrong format", zizmor: "clean", actionlint: "clean", want: ErrMalformedOutput},
		{name: "actionlint garbage", zizmor: "clean-zizmor", actionlint: "garbage", want: ErrMalformedOutput},
		{name: "actionlint exit 1 without findings", zizmor: "clean-zizmor", actionlint: "silent-exit1", want: ErrMalformedOutput},
		{name: "timeout", zizmor: "hang", actionlint: "clean", timeout: 300 * time.Millisecond, want: sandbox.ErrTimeout},
		{name: "output over the cap", zizmor: "flood", actionlint: "clean", want: sandbox.ErrOutputLimit},
		{name: "zizmor at another version", zizmor: "version-ok", actionlint: "clean", want: ErrVersionMismatch},
		{name: "zizmor version unreadable", zizmor: "version-bad", actionlint: "clean", want: ErrVersionMismatch},
		{name: "zizmor version call fails", zizmor: "version-exit3", actionlint: "clean", want: ErrVersionMismatch},
		{name: "actionlint at another version", zizmor: "clean-zizmor", actionlint: "version-ok", want: ErrVersionMismatch},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			timeout := tc.timeout
			if timeout == 0 {
				timeout = 30 * time.Second
			}

			tools := Tools{Gitleaks: bin(t, "gitleaks-clean"), Zizmor: bin(t, tc.zizmor), Actionlint: bin(t, tc.actionlint), Timeout: timeout}

			got, err := Run(context.Background(), tools, input())
			if !errors.Is(err, tc.want) {
				t.Fatalf("Run() error = %v, want %v", err, tc.want)
			}

			if len(got.Findings) != 0 {
				t.Errorf("a failed run returned %d findings", len(got.Findings))
			}
		})
	}
}

// A signal death is a crash, however the sandbox reports it. The run must fail.
func TestRunCrashIsAnError(t *testing.T) {
	t.Parallel()

	tools := Tools{Gitleaks: bin(t, "gitleaks-clean"), Zizmor: bin(t, "crash"), Actionlint: bin(t, "clean"), Timeout: 30 * time.Second}

	_, err := Run(context.Background(), tools, input())
	if !errors.Is(err, sandbox.ErrCrashed) && !errors.Is(err, ErrScannerFailed) {
		t.Fatalf("Run() error = %v, want a crash", err)
	}
}

func TestRunMissingBinary(t *testing.T) {
	t.Parallel()

	absent := filepath.Join(t.TempDir(), "absent")

	tests := []struct {
		name  string
		tools Tools
	}{
		{name: "zizmor", tools: Tools{Gitleaks: bin(t, "gitleaks-clean"), Zizmor: absent, Actionlint: bin(t, "clean"), Timeout: time.Minute}},
		{name: "actionlint", tools: Tools{Gitleaks: bin(t, "gitleaks-clean"), Zizmor: bin(t, "clean-zizmor"), Actionlint: absent, Timeout: time.Minute}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if _, err := Run(context.Background(), tc.tools, input()); !errors.Is(err, ErrScannerMissing) {
				t.Fatalf("Run() error = %v, want %v", err, ErrScannerMissing)
			}
		})
	}
}

// A scene for resolve: a repository, a binary outside it and the path to resolve.
type resolveScene struct {
	repo, outside, inside string
}

func newResolveScene(t *testing.T) resolveScene {
	t.Helper()

	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	scene := resolveScene{
		repo:    filepath.Join(root, "repo"),
		outside: filepath.Join(root, "tools", "zizmor"),
		inside:  filepath.Join(root, "repo", "tools", "bin", "zizmor"),
	}

	for _, path := range []string{scene.outside, scene.inside} {
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}

		if err := os.WriteFile(path, []byte("#!/bin/sh\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	return scene
}

func symlink(t *testing.T, target, link string) string {
	t.Helper()

	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}

	return link
}

// A binary the change under review could have chosen must never run: the path
// is judged where it is written and where it leads.
func TestResolveRefusesTheRepository(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		build func(t *testing.T, s resolveScene) (repo, path string)
		want  error
	}{
		{
			name:  "inside the repository",
			build: func(_ *testing.T, s resolveScene) (string, string) { return s.repo, s.inside },
			want:  ErrScannerInRepo,
		},
		{
			name: "at the top of the repository",
			build: func(t *testing.T, s resolveScene) (string, string) {
				t.Helper()

				top := filepath.Join(s.repo, "zizmor")
				if err := os.WriteFile(top, []byte("#!/bin/sh\n"), 0o600); err != nil {
					t.Fatal(err)
				}

				return s.repo, top
			},
			want: ErrScannerInRepo,
		},
		{
			name: "a link outside that leads into the repository",
			build: func(t *testing.T, s resolveScene) (string, string) {
				t.Helper()

				return s.repo, symlink(t, s.inside, filepath.Join(filepath.Dir(s.outside), "link"))
			},
			want: ErrScannerInRepo,
		},
		{
			name: "a link inside the repository that leads outside",
			build: func(t *testing.T, s resolveScene) (string, string) {
				t.Helper()

				return s.repo, symlink(t, s.outside, filepath.Join(s.repo, "link"))
			},
			want: ErrScannerInRepo,
		},
		{
			name: "the repository named through a link",
			build: func(t *testing.T, s resolveScene) (string, string) {
				t.Helper()

				return symlink(t, s.repo, s.repo+"-link"), s.inside
			},
			want: ErrScannerInRepo,
		},
		{
			name:  "outside the repository",
			build: func(_ *testing.T, s resolveScene) (string, string) { return s.repo, s.outside },
			want:  nil,
		},
		{
			name:  "no repository to check against",
			build: func(_ *testing.T, s resolveScene) (string, string) { return "", s.inside },
			want:  nil,
		},
		{
			name:  "a directory is not a scanner",
			build: func(_ *testing.T, s resolveScene) (string, string) { return s.repo, filepath.Dir(s.outside) },
			want:  ErrScannerMissing,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			repo, path := tc.build(t, newResolveScene(t))

			if _, err := resolve(path, nameZizmor, repo); !errors.Is(err, tc.want) {
				t.Fatalf("resolve() error = %v, want %v", err, tc.want)
			}
		})
	}
}

// The sandbox grants the scanner's own directory, so what runs is the real file.
func TestResolveReturnsTheRealPath(t *testing.T) {
	t.Parallel()

	s := newResolveScene(t)
	link := symlink(t, s.outside, filepath.Join(filepath.Dir(s.repo), "link"))

	got, err := resolve(link, nameZizmor, s.repo)
	if err != nil {
		t.Fatalf("resolve() error = %v", err)
	}

	if got != s.outside {
		t.Errorf("resolve() = %q, want %q", got, s.outside)
	}
}

func TestCheckIsolation(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		isolation sandbox.Isolation
		want      error
	}{
		{name: "full isolation", isolation: sandbox.Isolation{Backend: "landlock", ABI: 10, Degraded: nil}, want: nil},
		{name: "one gap", isolation: sandbox.Isolation{Backend: "landlock", ABI: 3, Degraded: []string{"network"}}, want: ErrSandboxDegraded},
		{name: "no backend", isolation: sandbox.Isolation{Backend: "rlimit", ABI: 0, Degraded: []string{"files", "network"}}, want: ErrSandboxDegraded},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if err := checkIsolation(tc.isolation); !errors.Is(err, tc.want) {
				t.Fatalf("checkIsolation() error = %v, want %v", err, tc.want)
			}
		})
	}
}

// A change with no file and no pull request text needs no scanner, installed or
// not. Any changed file is scanned for secrets (see secrets_test.go).
func TestRunSkipsWhenNothingToScan(t *testing.T) {
	t.Parallel()

	absent := filepath.Join(t.TempDir(), "absent")
	tools := Tools{Gitleaks: bin(t, "gitleaks-clean"), Zizmor: absent, Actionlint: absent, Timeout: time.Minute}

	tests := []struct {
		name string
		in   Input
	}{
		{name: "no change", in: Input{Changed: nil, Renames: nil, Base: mapTree{}, Head: mapTree{workflowPath: "x"}}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := Run(context.Background(), tools, tc.in)
			if err != nil {
				t.Fatalf("Run() error = %v", err)
			}

			if len(got.Findings) != 0 || got.Degraded {
				t.Errorf("Run() = %+v, want nothing", got)
			}
		})
	}
}

func ruleIDs(findings []review.Finding) []string {
	rules := make([]string, 0, len(findings))
	for _, f := range findings {
		rules = append(rules, f.RuleID)
	}

	return rules
}

// The base's findings are what the change did not add.
func TestRunDifferential(t *testing.T) {
	t.Parallel()

	const oldPath = ".github/workflows/old.yml"

	tools := Tools{Gitleaks: bin(t, "gitleaks-clean"), Zizmor: bin(t, "zizmor"), Actionlint: bin(t, "actionlint"), Timeout: 30 * time.Second}
	edited := strings.Replace(workflowText, "write-all", "read-all", 1)

	tests := []struct {
		name string
		in   Input
		want []string
	}{
		{
			name: "file is new",
			in:   input(),
			want: []string{"zizmor/excessive-permissions", "actionlint/expression"},
		},
		{
			name: "findings are old",
			in:   Input{Changed: changed(workflowPath), Renames: nil, Base: mapTree{workflowPath: workflowText}, Head: mapTree{workflowPath: workflowText}},
			want: []string{},
		},
		{
			name: "one flagged line changed",
			in:   Input{Changed: changed(workflowPath), Renames: nil, Base: mapTree{workflowPath: edited}, Head: mapTree{workflowPath: workflowText}},
			want: []string{"zizmor/excessive-permissions"},
		},
		{
			name: "renamed file keeps its old findings",
			in: Input{
				Changed: changed(workflowPath),
				Renames: []Rename{{Old: review.NewUntrusted(oldPath), New: review.NewUntrusted(workflowPath)}},
				Base:    mapTree{oldPath: workflowText},
				Head:    mapTree{workflowPath: workflowText},
			},
			want: []string{},
		},
		{
			name: "moved from outside the workflows",
			in: Input{
				Changed: changed(workflowPath),
				Renames: []Rename{{Old: review.NewUntrusted("docs/ci.txt"), New: review.NewUntrusted(workflowPath)}},
				Base:    mapTree{"docs/ci.txt": workflowText},
				Head:    mapTree{workflowPath: workflowText},
			},
			want: []string{"zizmor/excessive-permissions", "actionlint/expression"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := Run(context.Background(), tools, tc.in)
			if err != nil {
				t.Fatalf("Run() error = %v", err)
			}

			if diff := cmp.Diff(tc.want, ruleIDs(got.Findings)); diff != "" {
				t.Errorf("rules (-want +got):\n%s", diff)
			}
		})
	}
}

func TestRunReportsFilesZizmorRefuses(t *testing.T) {
	t.Parallel()

	const (
		badPath  = ".github/workflows/bad.yml"
		goodPath = ".github/workflows/good.yml"
		fixture  = "testdata/action.yml"
	)

	type row struct {
		Rule     string
		Severity review.Severity
		Path     string
	}

	tests := []struct {
		name   string
		zizmor string
		in     Input
		want   []row
	}{
		{
			name:   "workflow blocks",
			zizmor: "refuse",
			in:     Input{Changed: changed(badPath), Renames: nil, Base: mapTree{}, Head: mapTree{badPath: "{{{"}},
			want:   []row{{ruleNotAudited, review.SeverityHigh, badPath}},
		},
		{
			name:   "action file elsewhere does not block",
			zizmor: "refuse",
			in:     Input{Changed: changed(fixture), Renames: nil, Base: mapTree{}, Head: mapTree{fixture: "name: x"}},
			want:   []row{{ruleNotAudited, review.SeverityMedium, fixture}},
		},
		{
			name:   "only the file at fault",
			zizmor: "refuse-bad",
			in: Input{
				Changed: changed(goodPath, badPath),
				Renames: nil,
				Base:    mapTree{},
				Head:    mapTree{badPath: "{{{", goodPath: workflowText},
			},
			want: []row{{ruleNotAudited, review.SeverityHigh, badPath}},
		},
		{
			name:   "changed and still unparseable",
			zizmor: "refuse",
			in:     Input{Changed: changed(badPath), Renames: nil, Base: mapTree{badPath: "{{{"}, Head: mapTree{badPath: "{{{ edited"}},
			want:   []row{{ruleNotAudited, review.SeverityHigh, badPath}},
		},
		{
			name:   "identical and unparseable on both sides",
			zizmor: "refuse",
			in:     Input{Changed: changed(badPath), Renames: nil, Base: mapTree{badPath: "{{{"}, Head: mapTree{badPath: "{{{"}},
			want:   []row{},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tools := Tools{Gitleaks: bin(t, "gitleaks-clean"), Zizmor: bin(t, tc.zizmor), Actionlint: bin(t, "clean"), Timeout: 30 * time.Second}

			got, err := Run(context.Background(), tools, tc.in)
			if err != nil {
				t.Fatalf("Run() error = %v", err)
			}

			rows := make([]row, 0, len(got.Findings))
			for _, f := range got.Findings {
				rows = append(rows, row{f.RuleID, f.Severity, f.Path.Raw()})
			}

			if diff := cmp.Diff(tc.want, rows); diff != "" {
				t.Errorf("findings (-want +got):\n%s", diff)
			}
		})
	}
}

// A refusal no single file explains is a scanner failure, not a finding.
func TestRunRefusedSetWithoutBadFileFails(t *testing.T) {
	t.Parallel()

	const other = ".github/workflows/other.yml"

	tools := Tools{Gitleaks: bin(t, "gitleaks-clean"), Zizmor: bin(t, "refuse-set"), Actionlint: bin(t, "clean"), Timeout: 30 * time.Second}
	in := Input{
		Changed: changed(workflowPath, other),
		Renames: nil,
		Base:    mapTree{},
		Head:    mapTree{workflowPath: workflowText, other: workflowText},
	}

	if _, err := Run(context.Background(), tools, in); !errors.Is(err, ErrScannerFailed) {
		t.Fatalf("Run() error = %v, want %v", err, ErrScannerFailed)
	}
}

func TestRunTreeProblems(t *testing.T) {
	t.Parallel()

	tools := Tools{Gitleaks: bin(t, "gitleaks-clean"), Zizmor: bin(t, "clean-zizmor"), Actionlint: bin(t, "clean"), Timeout: 30 * time.Second}

	tests := []struct {
		name string
		in   Input
		want error
	}{
		{
			name: "changed workflow missing from head",
			in:   Input{Changed: changed(workflowPath), Renames: nil, Base: mapTree{}, Head: mapTree{}},
			want: ErrTree,
		},
		{
			name: "path leaves the tree",
			in:   Input{Changed: changed("../../action.yml"), Renames: nil, Base: mapTree{}, Head: mapTree{"../../action.yml": "x"}},
			want: ErrTree,
		},
		{
			name: "absolute path",
			in:   Input{Changed: changed("/tmp/action.yml"), Renames: nil, Base: mapTree{}, Head: mapTree{"/tmp/action.yml": "x"}},
			want: ErrTree,
		},
		{
			name: "too much content",
			in: Input{
				Changed: changed(workflowPath),
				Renames: nil,
				Base:    mapTree{},
				Head:    mapTree{workflowPath: strings.Repeat("x", maxTreeBytes+1)},
			},
			want: ErrTooLarge,
		},
		{
			name: "too many files",
			in:   manyWorkflows(maxTreeFiles + 1),
			want: ErrTooLarge,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if _, err := Run(context.Background(), tools, tc.in); !errors.Is(err, tc.want) {
				t.Fatalf("Run() error = %v, want %v", err, tc.want)
			}
		})
	}
}

func manyWorkflows(n int) Input {
	tree := mapTree{}
	paths := make([]string, 0, n)

	for i := range n {
		p := ".github/workflows/w" + strconv.Itoa(i) + ".yml"
		tree[p] = "x"
		paths = append(paths, p)
	}

	return Input{Changed: changed(paths...), Renames: nil, Base: mapTree{}, Head: tree}
}

// Only the listed files reach the scanners: a pull request's own zizmor.yml must
// not.
func TestMaterialize(t *testing.T) {
	t.Parallel()

	dir := filepath.Join(t.TempDir(), "side")
	tree := mapTree{
		workflowPath:         "on: push\n",
		"sub/action.yml":     "name: a",
		".github/zizmor.yml": "rules: {}\n",
		"main.go":            "package main\n",
	}

	sources, err := materialize(dir, tree, []string{workflowPath, "sub/action.yml"})
	if err != nil {
		t.Fatalf("materialize() error = %v", err)
	}

	wantLines := map[string][]string{workflowPath: {"on: push", ""}, "sub/action.yml": {"name: a"}}
	if diff := cmp.Diff(wantLines, linesOf(sources)); diff != "" {
		t.Errorf("lines (-want +got):\n%s", diff)
	}

	var got []string

	err = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}

		rel, err := filepath.Rel(dir, p)
		got = append(got, rel)

		return err
	})
	if err != nil {
		t.Fatal(err)
	}

	if diff := cmp.Diff([]string{workflowPath, "sub/action.yml"}, got); diff != "" {
		t.Errorf("files (-want +got):\n%s", diff)
	}
}

func linesOf(sources map[string]source) map[string][]string {
	out := make(map[string][]string, len(sources))
	for file, src := range sources {
		out[file] = src.lines
	}

	return out
}

// A root-level action.yml has "." as its directory, which os.Root must accept.
func TestMaterializeRootLevelAction(t *testing.T) {
	t.Parallel()

	dir := filepath.Join(t.TempDir(), "side")

	sources, err := materialize(dir, mapTree{"action.yml": "name: a\n"}, []string{"action.yml"})
	if err != nil {
		t.Fatalf("materialize() error = %v", err)
	}

	if diff := cmp.Diff(map[string][]string{"action.yml": {"name: a", ""}}, linesOf(sources)); diff != "" {
		t.Errorf("lines (-want +got):\n%s", diff)
	}

	got, err := os.ReadFile(filepath.Join(dir, "action.yml"))
	if err != nil {
		t.Fatal(err)
	}

	if string(got) != "name: a\n" {
		t.Errorf("action.yml = %q", got)
	}
}

func TestBasePaths(t *testing.T) {
	t.Parallel()

	const moved = ".github/workflows/moved.yml"

	in := Input{
		Changed: nil,
		Renames: []Rename{
			{Old: review.NewUntrusted(".github/workflows/a.yml"), New: review.NewUntrusted(moved)},
			{Old: review.NewUntrusted("notes.txt"), New: review.NewUntrusted(".github/workflows/n.yml")},
		},
		Base: mapTree{workflowPath: "x", ".github/workflows/a.yml": "y", "notes.txt": "z"},
		Head: mapTree{},
	}

	got := basePaths(in, []string{workflowPath, moved, ".github/workflows/n.yml", ".github/workflows/new.yml"})

	want := map[string][]string{workflowPath: {workflowPath}, ".github/workflows/a.yml": {moved}}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("basePaths() (-want +got):\n%s", diff)
	}
}

// A rename maps only inside one directory, compared byte for byte. A fixture moved
// into the workflows directory starts to run there, a directory that differs in case
// never ran, and an action moved elsewhere is a different action to its callers.
func TestBasePathsMapRenamesWithinADirectory(t *testing.T) {
	t.Parallel()

	const (
		deploy  = ".github/workflows/deploy.yml"
		nested  = ".github/workflows/from-action.yml"
		moved   = "sub/action.yml"
		upper   = ".github/workflows/upper.yml"
		lower   = ".github/workflows/lower.yml"
		renamed = "dir/action.yaml"
	)

	in := Input{
		Changed: nil,
		Renames: []Rename{
			{Old: review.NewUntrusted("testdata/action.yml"), New: review.NewUntrusted(deploy)},
			{Old: review.NewUntrusted("action.yml"), New: review.NewUntrusted(moved)},
			{Old: review.NewUntrusted(".github/workflows/old.yml"), New: review.NewUntrusted("other/action.yml")},
			{Old: review.NewUntrusted("nested/action.yaml"), New: review.NewUntrusted(nested)},
			{Old: review.NewUntrusted(".GitHub/workflows/upper.yml"), New: review.NewUntrusted(upper)},
			{Old: review.NewUntrusted(".github/Workflows/lower.yml"), New: review.NewUntrusted(lower)},
			{Old: review.NewUntrusted("dir/action.yml"), New: review.NewUntrusted(renamed)},
		},
		Base: mapTree{
			"testdata/action.yml": "a", "action.yml": "b", ".github/workflows/old.yml": "c", "nested/action.yaml": "d",
			".GitHub/workflows/upper.yml": "e", ".github/Workflows/lower.yml": "f", "dir/action.yml": "g",
		},
		Head: mapTree{},
	}

	got := basePaths(in, []string{deploy, nested, moved, "other/action.yml", upper, lower, renamed})

	want := map[string][]string{"dir/action.yml": {renamed}}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("basePaths() (-want +got):\n%s", diff)
	}
}

func TestTargets(t *testing.T) {
	t.Parallel()

	head := mapTree{workflowPath: "x", "action.yml": "y", "main.go": "z"}
	in := Input{Changed: changed("main.go", workflowPath, "action.yml", workflowPath), Renames: nil, Base: mapTree{}, Head: head}

	got, err := targets(in)
	if err != nil {
		t.Fatalf("targets() error = %v", err)
	}

	if diff := cmp.Diff([]string{".github/workflows/ci.yml", "action.yml"}, got); diff != "" {
		t.Errorf("targets (-want +got):\n%s", diff)
	}
}

// An option-shaped file name must stay an operand (T7).
func TestArgsKeepFilesAsOperands(t *testing.T) {
	t.Parallel()

	files := []string{"--fix/action.yml", ".github/workflows/ci.yml"}

	for name, args := range map[string][]string{
		"zizmor":     zizmorArgs(files),
		"actionlint": actionlintArgs(files),
	} {
		operands := args[len(args)-len(files):]
		if diff := cmp.Diff([]string{"./--fix/action.yml", "./.github/workflows/ci.yml"}, operands); diff != "" {
			t.Errorf("%s operands (-want +got):\n%s", name, diff)
		}
	}
}

// zizmor must never contact the network or skip a file silently (D5, D6).
func TestZizmorArgsPinSafety(t *testing.T) {
	t.Parallel()

	args := zizmorArgs(nil)

	for _, flag := range []string{"--offline", "--strict-collection", "--no-config", "--no-ignores", "--persona=pedantic", "--format=sarif"} {
		if !slices.Contains(args, flag) {
			t.Errorf("zizmor args lack %s", flag)
		}
	}
}

// actionlint reads action metadata as a broken workflow, so it gets workflows
// only.
func TestActionlintSkipsActionMetadata(t *testing.T) {
	t.Parallel()

	tools := Tools{Gitleaks: bin(t, "gitleaks-clean"), Zizmor: bin(t, "clean-zizmor"), Actionlint: bin(t, "exit3"), Timeout: 30 * time.Second}
	in := Input{Changed: changed("sub/action.yml"), Renames: nil, Base: mapTree{}, Head: mapTree{"sub/action.yml": "name: a\n"}}

	if _, err := Run(context.Background(), tools, in); err != nil {
		t.Fatalf("Run() error = %v, want actionlint skipped", err)
	}
}

func TestInspect(t *testing.T) {
	t.Parallel()

	absent := filepath.Join(t.TempDir(), "absent")

	tests := []struct {
		name  string
		tools Tools
		want  []ToolVersion
	}{
		{
			name:  "versions",
			tools: Tools{Zizmor: bin(t, "version-ok"), Actionlint: bin(t, "version-ok"), Gitleaks: bin(t, "version-ok"), OSVScanner: bin(t, "version-ok"), Timeout: 30 * time.Second},
			want: []ToolVersion{
				{Name: "zizmor", Version: "1.2.3", Problem: "", Pinned: pinnedZizmor},
				{Name: "actionlint", Version: "1.2.3", Problem: "", Pinned: pinnedActionlint},
				{Name: "gitleaks", Version: "1.2.3", Problem: "", Pinned: pinnedGitleaks},
				{Name: "osv-scanner", Version: "1.2.3", Problem: "", Pinned: pinnedOSV},
			},
		},
		{
			name:  "problems are fixed text",
			tools: Tools{Zizmor: absent, Actionlint: bin(t, "version-bad"), Gitleaks: absent, OSVScanner: bin(t, "version-bad"), Timeout: 30 * time.Second},
			want: []ToolVersion{
				{Name: "zizmor", Version: "", Problem: problemMissing, Pinned: pinnedZizmor},
				{Name: "actionlint", Version: "", Problem: problemVersion, Pinned: pinnedActionlint},
				{Name: "gitleaks", Version: "", Problem: problemMissing, Pinned: pinnedGitleaks},
				{Name: "osv-scanner", Version: "", Problem: problemVersion, Pinned: pinnedOSV},
			},
		},
		{
			name:  "a failing scanner",
			tools: Tools{Zizmor: bin(t, "version-exit3"), Actionlint: bin(t, "version-ok"), Gitleaks: bin(t, "gitleaks-clean"), OSVScanner: bin(t, "osv-scanner"), Timeout: 30 * time.Second},
			want: []ToolVersion{
				{Name: "zizmor", Version: "", Problem: problemVersion, Pinned: pinnedZizmor},
				{Name: "actionlint", Version: "1.2.3", Problem: "", Pinned: pinnedActionlint},
				{Name: "gitleaks", Version: "8.30.1", Problem: "", Pinned: pinnedGitleaks},
				{Name: "osv-scanner", Version: "2.7.1", Problem: "", Pinned: pinnedOSV},
			},
		},
		{
			name: "a scanner inside the repository",
			tools: Tools{
				Zizmor: bin(t, "version-zizmor"), Actionlint: bin(t, "version-actionlint"), Gitleaks: bin(t, "gitleaks"), OSVScanner: bin(t, "osv-scanner"),
				Timeout: 30 * time.Second, RepoDir: filepath.Dir(bin(t, "version-zizmor")),
			},
			want: []ToolVersion{
				{Name: "zizmor", Version: "", Problem: problemInRepo, Pinned: pinnedZizmor},
				{Name: "actionlint", Version: "", Problem: problemInRepo, Pinned: pinnedActionlint},
				{Name: "gitleaks", Version: "", Problem: problemInRepo, Pinned: pinnedGitleaks},
				{Name: "osv-scanner", Version: "", Problem: problemInRepo, Pinned: pinnedOSV},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := Inspect(context.Background(), tc.tools)
			if err != nil {
				t.Fatalf("Inspect() error = %v", err)
			}

			if diff := cmp.Diff(tc.want, got.Tools); diff != "" {
				t.Errorf("Tools (-want +got):\n%s", diff)
			}

			if got.Isolation.Backend == "" {
				t.Error("Isolation.Backend is empty")
			}
		})
	}
}

// The real scanners, when this machine has them: the flags the adapters pass
// and the output they parse must match what the installed versions do.
func TestRealScanners(t *testing.T) {
	t.Parallel()

	for _, name := range []string{"zizmor", "actionlint"} {
		if _, err := exec.LookPath(name); err != nil {
			t.Skipf("%s is not installed", name)
		}
	}

	workflow := `name: bad
on: pull_request_target
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: echo "${{ github.event.pull_request.title }}"
`
	in := Input{Changed: changed(workflowPath), Renames: nil, Base: mapTree{}, Head: mapTree{workflowPath: workflow}}

	got, err := Run(context.Background(), Tools{Zizmor: "", Actionlint: "", Timeout: time.Minute}, in)
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}

	seen := map[string]bool{}
	for _, f := range got.Findings {
		seen[f.RuleID] = true

		if f.Path.Raw() != workflowPath {
			t.Errorf("%s: path = %q", f.RuleID, f.Path.Raw())
		}
	}

	for _, rule := range []string{"zizmor/dangerous-triggers", "zizmor/template-injection", "actionlint/expression"} {
		if !seen[rule] {
			t.Errorf("no %s finding in %v", rule, seen)
		}
	}
}

// A workflow zizmor cannot parse is a finding, so one bad file cannot hide the
// others or stop the review.
func TestRealScannersReportBrokenWorkflow(t *testing.T) {
	t.Parallel()

	if _, err := exec.LookPath("zizmor"); err != nil {
		t.Skip("zizmor is not installed")
	}

	in := Input{Changed: changed(workflowPath), Renames: nil, Base: mapTree{}, Head: mapTree{workflowPath: "{{{ not yaml"}}
	tools := Tools{Zizmor: "", Actionlint: bin(t, "clean"), Timeout: time.Minute}

	got, err := Run(context.Background(), tools, in)
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}

	if len(got.Findings) != 1 || got.Findings[0].RuleID != ruleNotAudited || got.Findings[0].Severity != review.SeverityHigh {
		t.Fatalf("findings = %+v, want one High %s", got.Findings, ruleNotAudited)
	}
}

func requireRealScanners(t *testing.T) {
	t.Helper()

	for _, name := range []string{"zizmor", "actionlint"} {
		if _, err := exec.LookPath(name); err != nil {
			t.Skipf("%s is not installed", name)
		}
	}
}

// The differential must not hide what a change adds, and must not report what it
// left alone.
func TestRealScannersDifferential(t *testing.T) {
	t.Parallel()

	requireRealScanners(t)

	const base = `name: ci
on: pull_request
permissions: {}
jobs:
  a:
    name: a
    runs-on: ubuntu-24.04
    permissions: {}
    steps:
      - run: echo "${{ github.event.pull_request.title }}"
`

	tests := []struct {
		name string
		head string
		want string
	}{
		{name: "edit elsewhere adds nothing", head: base + "      - run: echo done\n", want: ""},
		{
			name: "new trigger is reported",
			head: strings.Replace(base, "on: pull_request\n", "on: pull_request_target\n", 1),
			want: "zizmor/dangerous-triggers",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			in := Input{Changed: changed(workflowPath), Renames: nil, Base: mapTree{workflowPath: base}, Head: mapTree{workflowPath: tc.head}}

			got, err := Run(context.Background(), Tools{Zizmor: "", Actionlint: "", Timeout: time.Minute}, in)
			if err != nil {
				t.Fatalf("Run() error = %v", err)
			}

			rules := ruleIDs(got.Findings)

			if tc.want == "" && len(rules) != 0 {
				t.Errorf("rules = %v, want none", rules)
			}

			if tc.want != "" && !slices.Contains(rules, tc.want) {
				t.Errorf("rules = %v, want %s", rules, tc.want)
			}
		})
	}
}

// A zizmor that fails on everything must not pass for one that refused a file.
func TestRunCanaryMustAudit(t *testing.T) {
	t.Parallel()

	for _, fake := range []string{"refuse-all", "refuse-canary-clean"} {
		t.Run(fake, func(t *testing.T) {
			t.Parallel()

			tools := Tools{Zizmor: bin(t, fake), Actionlint: bin(t, "clean"), Timeout: 30 * time.Second}

			got, err := Run(context.Background(), tools, input())
			if !errors.Is(err, ErrScannerFailed) {
				t.Fatalf("Run() error = %v, want %v", err, ErrScannerFailed)
			}

			if len(got.Findings) != 0 {
				t.Errorf("a failed run returned %d findings", len(got.Findings))
			}
		})
	}
}
