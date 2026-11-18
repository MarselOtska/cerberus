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

const workflowPath = ".github/workflows/ci.yml"

// mapTree is a commit held in memory.
type mapTree map[string]string

func (m mapTree) Paths() []review.Untrusted {
	out := make([]review.Untrusted, 0, len(m))
	for p := range m {
		out = append(out, review.NewUntrusted(p))
	}

	slices.SortFunc(out, func(a, b review.Untrusted) int { return strings.Compare(a.Raw(), b.Raw()) })

	return out
}

func (m mapTree) File(p review.Untrusted) (review.Untrusted, bool) {
	content, ok := m[p.Raw()]

	return review.NewUntrusted(content), ok
}

// lyingTree lists a file it cannot read.
type lyingTree struct{ mapTree }

func (lyingTree) File(review.Untrusted) (review.Untrusted, bool) {
	return review.NewUntrusted(""), false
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
	return Input{Changed: changed(workflowPath), Head: mapTree{workflowPath: "on: push\n"}}
}

func TestRunFindings(t *testing.T) {
	t.Parallel()

	tools := Tools{Zizmor: bin(t, "zizmor"), Actionlint: bin(t, "actionlint"), Timeout: 30 * time.Second}

	got, err := Run(context.Background(), tools, input())
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}

	type row struct {
		Rule     string
		Severity review.Severity
		Path     string
		Line     int
	}

	rows := make([]row, 0, len(got.Findings))
	for _, f := range got.Findings {
		rows = append(rows, row{f.RuleID, f.Severity, f.Path.Raw(), f.Line})
	}

	want := []row{
		{"zizmor/excessive-permissions", review.SeverityHigh, workflowPath, 5},
		{"actionlint/expression", review.SeverityMedium, workflowPath, 9},
	}
	if diff := cmp.Diff(want, rows); diff != "" {
		t.Errorf("findings (-want +got):\n%s", diff)
	}
}

// Scanner output quotes the pull request, so it must be inert on a terminal.
func TestRunOutputIsInertWhenRendered(t *testing.T) {
	t.Parallel()

	tools := Tools{Zizmor: bin(t, "zizmor"), Actionlint: bin(t, "clean"), Timeout: 30 * time.Second}

	got, err := Run(context.Background(), tools, input())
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
		{name: "actionlint unexpected exit", zizmor: "clean", actionlint: "exit3", want: ErrScannerFailed},
		{name: "zizmor garbage", zizmor: "garbage", actionlint: "clean", want: ErrMalformedOutput},
		{name: "actionlint garbage", zizmor: "clean", actionlint: "garbage", want: ErrMalformedOutput},
		{name: "actionlint exit 1 without findings", zizmor: "clean", actionlint: "silent-exit1", want: ErrMalformedOutput},
		{name: "timeout", zizmor: "hang", actionlint: "clean", timeout: 300 * time.Millisecond, want: sandbox.ErrTimeout},
		{name: "output over the cap", zizmor: "flood", actionlint: "clean", want: sandbox.ErrOutputLimit},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			timeout := tc.timeout
			if timeout == 0 {
				timeout = 30 * time.Second
			}

			tools := Tools{Zizmor: bin(t, tc.zizmor), Actionlint: bin(t, tc.actionlint), Timeout: timeout}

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

// Inside bubblewrap a signal death surfaces as an exit code, outside as a
// crash. Either way the run must fail.
func TestRunCrashIsAnError(t *testing.T) {
	t.Parallel()

	tools := Tools{Zizmor: bin(t, "crash"), Actionlint: bin(t, "clean"), Timeout: 30 * time.Second}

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
		{name: "zizmor", tools: Tools{Zizmor: absent, Actionlint: bin(t, "clean"), Timeout: time.Minute}},
		{name: "actionlint", tools: Tools{Zizmor: bin(t, "clean"), Actionlint: absent, Timeout: time.Minute}},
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

// A change that touches no workflow needs no scanner, installed or not.
func TestRunSkipsWhenNothingToScan(t *testing.T) {
	t.Parallel()

	absent := filepath.Join(t.TempDir(), "absent")
	tools := Tools{Zizmor: absent, Actionlint: absent, Timeout: time.Minute}

	tests := []struct {
		name string
		in   Input
	}{
		{name: "no change", in: Input{Changed: nil, Head: mapTree{workflowPath: "x"}}},
		{name: "other files", in: Input{Changed: changed("main.go"), Head: mapTree{"main.go": "x", workflowPath: "y"}}},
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

func TestRunTreeProblems(t *testing.T) {
	t.Parallel()

	tools := Tools{Zizmor: bin(t, "clean"), Actionlint: bin(t, "clean"), Timeout: 30 * time.Second}

	tests := []struct {
		name string
		in   Input
		want error
	}{
		{
			name: "changed workflow missing from head",
			in:   Input{Changed: changed(workflowPath), Head: mapTree{}},
			want: ErrTree,
		},
		{
			name: "listed file cannot be read",
			in:   Input{Changed: changed(workflowPath), Head: lyingTree{mapTree{workflowPath: "x"}}},
			want: ErrTree,
		},
		{
			name: "path leaves the tree",
			in:   Input{Changed: changed("../../action.yml"), Head: mapTree{"../../action.yml": "x"}},
			want: ErrTree,
		},
		{
			name: "absolute path",
			in:   Input{Changed: changed("/tmp/action.yml"), Head: mapTree{"/tmp/action.yml": "x"}},
			want: ErrTree,
		},
		{
			name: "too much content",
			in: Input{
				Changed: changed(workflowPath),
				Head:    mapTree{workflowPath: strings.Repeat("x", maxTreeBytes+1)},
			},
			want: ErrTooLarge,
		},
		{
			name: "too many files",
			in:   Input{Changed: changed(workflowPath), Head: manyWorkflows(maxTreeFiles + 1)},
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

func manyWorkflows(n int) mapTree {
	tree := mapTree{workflowPath: "x"}
	for i := range n {
		tree[".github/workflows/w"+strconv.Itoa(i)+".yml"] = "x"
	}

	return tree
}

func TestMaterialize(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	tree := mapTree{
		workflowPath:           "on: push\n",
		"sub/action.yml":       "name: a\n",
		"main.go":              "package main\n",
		".github/workflows/x":  "not a workflow\n",
		".github/dependabot.y": "no\n",
	}

	if err := materialize(dir, tree); err != nil {
		t.Fatalf("materialize() error = %v", err)
	}

	var got []string

	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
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

func TestTargets(t *testing.T) {
	t.Parallel()

	head := mapTree{workflowPath: "x", "action.yml": "y", "main.go": "z"}
	in := Input{Changed: changed("main.go", workflowPath, "action.yml", workflowPath), Head: head}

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

	for _, flag := range []string{"--offline", "--strict-collection", "--no-config", "--no-ignores", "--format=json-v1"} {
		if !slices.Contains(args, flag) {
			t.Errorf("zizmor args lack %s", flag)
		}
	}
}

// actionlint reads action metadata as a broken workflow, so it gets workflows
// only.
func TestActionlintSkipsActionMetadata(t *testing.T) {
	t.Parallel()

	tools := Tools{Zizmor: bin(t, "clean"), Actionlint: bin(t, "exit3"), Timeout: 30 * time.Second}
	in := Input{Changed: changed("sub/action.yml"), Head: mapTree{"sub/action.yml": "name: a\n"}}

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
			tools: Tools{Zizmor: bin(t, "version-ok"), Actionlint: bin(t, "version-ok"), Timeout: 30 * time.Second},
			want: []ToolVersion{
				{Name: "zizmor", Version: "1.2.3", Problem: ""},
				{Name: "actionlint", Version: "1.2.3", Problem: ""},
			},
		},
		{
			name:  "problems are fixed text",
			tools: Tools{Zizmor: absent, Actionlint: bin(t, "version-bad"), Timeout: 30 * time.Second},
			want: []ToolVersion{
				{Name: "zizmor", Version: "", Problem: problemMissing},
				{Name: "actionlint", Version: "", Problem: problemVersion},
			},
		},
		{
			name:  "a failing scanner",
			tools: Tools{Zizmor: bin(t, "exit3"), Actionlint: bin(t, "version-ok"), Timeout: 30 * time.Second},
			want: []ToolVersion{
				{Name: "zizmor", Version: "", Problem: problemVersion},
				{Name: "actionlint", Version: "1.2.3", Problem: ""},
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
	in := Input{Changed: changed(workflowPath), Head: mapTree{workflowPath: workflow}}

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

func TestRealScannersFailClosedOnBrokenWorkflow(t *testing.T) {
	t.Parallel()

	if _, err := exec.LookPath("zizmor"); err != nil {
		t.Skip("zizmor is not installed")
	}

	in := Input{Changed: changed(workflowPath), Head: mapTree{workflowPath: "{{{ not yaml"}}
	tools := Tools{Zizmor: "", Actionlint: bin(t, "clean"), Timeout: time.Minute}

	if _, err := Run(context.Background(), tools, in); !errors.Is(err, ErrScannerFailed) {
		t.Fatalf("Run() error = %v, want %v", err, ErrScannerFailed)
	}
}
