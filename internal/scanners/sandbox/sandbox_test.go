//go:build linux || darwin

package sandbox

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"go.uber.org/goleak"
)

const (
	canaryKey   = "CERBERUS_TEST_CANARY_TOKEN"
	canaryValue = "must-not-reach-a-scanner"
)

// TestMain runs the helper first: the sandbox re-executes this test binary to
// apply limits. The canary is what the env-scrub test looks for.
func TestMain(m *testing.M) {
	HelperMain()

	if err := os.Setenv(canaryKey, canaryValue); err != nil {
		os.Exit(1)
	}

	goleak.VerifyTestMain(m)
}

func fake(t *testing.T) string {
	t.Helper()

	path, err := filepath.Abs(filepath.Join("testdata", "fake-scanner"))
	if err != nil {
		t.Fatal(err)
	}

	return path
}

func spec(t *testing.T, args ...string) Spec {
	t.Helper()

	return Spec{
		Path:      fake(t),
		Args:      args,
		Dir:       t.TempDir(),
		Timeout:   30 * time.Second,
		Limits:    Limits{CPUSeconds: 30, MemoryBytes: 4 << 30, FileSizeBytes: 1 << 20, Processes: 4096},
		MaxStdout: 1 << 20,
		MaxStderr: 1 << 10,
	}
}

func box(t *testing.T) *Sandbox {
	t.Helper()

	s, err := New(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	return s
}

func TestRunResult(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		args       []string
		wantStdout string
		wantStderr string
		wantCode   int
	}{
		{name: "output and exit zero", args: []string{"ok", "x"}, wantStdout: "out:x\n", wantStderr: "err\n", wantCode: 0},
		{name: "non-zero exit is a result", args: []string{"exit3"}, wantCode: 3},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			s := box(t)

			got, err := s.Run(context.Background(), spec(t, tc.args...))
			if err != nil {
				t.Fatalf("Run() error = %v", err)
			}

			want := Result{
				Stdout:          []byte(tc.wantStdout),
				Stderr:          []byte(tc.wantStderr),
				StderrTruncated: false,
				ExitCode:        tc.wantCode,
				Isolation:       s.Isolation(),
			}
			if diff := cmp.Diff(want, got, cmpopts.EquateEmpty()); diff != "" {
				t.Errorf("Run() (-want +got):\n%s", diff)
			}
		})
	}
}

func TestRunFailures(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		args    []string
		mutate  func(*Spec)
		want    error
		maxTime time.Duration
	}{
		{
			name:    "timeout",
			args:    []string{"spawn", "/dev/null"},
			mutate:  func(s *Spec) { s.Timeout = 300 * time.Millisecond },
			want:    ErrTimeout,
			maxTime: 10 * time.Second,
		},
		{
			name:    "stdout over the cap",
			args:    []string{"flood"},
			mutate:  func(s *Spec) { s.MaxStdout = 4096 },
			want:    ErrOutputLimit,
			maxTime: 10 * time.Second,
		},
		{
			name:    "child left holding stdout",
			args:    []string{"hold"},
			mutate:  func(*Spec) {},
			want:    ErrCrashed,
			maxTime: 15 * time.Second,
		},
		{
			name:    "helper failure code",
			args:    []string{"exit125"},
			mutate:  func(*Spec) {},
			want:    ErrStart,
			maxTime: 10 * time.Second,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			sp := spec(t, tc.args...)
			tc.mutate(&sp)

			start := time.Now()

			_, err := box(t).Run(context.Background(), sp)
			if !errors.Is(err, tc.want) {
				t.Fatalf("Run() error = %v, want %v", err, tc.want)
			}

			if took := time.Since(start); took > tc.maxTime {
				t.Errorf("Run() took %v, want under %v", took, tc.maxTime)
			}
		})
	}
}

// A signal death inside bubblewrap comes back as an exit code above 128, so
// callers must treat any code they do not expect as a failure.
func TestRunCrash(t *testing.T) {
	t.Parallel()

	s := box(t)

	got, err := s.Run(context.Background(), spec(t, "segv"))
	if s.Isolation().Backend == BackendBubblewrap {
		if err == nil && got.ExitCode <= 128 {
			t.Fatalf("ExitCode = %d, want a signal death", got.ExitCode)
		}

		return
	}

	if !errors.Is(err, ErrCrashed) {
		t.Fatalf("Run() error = %v, want %v", err, ErrCrashed)
	}
}

func TestRunParentCancel(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := box(t).Run(ctx, spec(t, "ok", "x"))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Run() error = %v, want %v", err, context.Canceled)
	}
}

func TestRunKillsProcessGroup(t *testing.T) {
	t.Parallel()

	s := box(t)
	if s.Isolation().Backend == BackendBubblewrap {
		t.Skip("the pid namespace hides the child's pid from the test")
	}

	sp := spec(t)
	pidFile := filepath.Join(sp.Dir, "pid")
	sp.Args = []string{"spawn", pidFile}
	sp.Timeout = time.Second

	if _, err := s.Run(context.Background(), sp); !errors.Is(err, ErrTimeout) {
		t.Fatalf("Run() error = %v, want %v", err, ErrTimeout)
	}

	data, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatal(err)
	}

	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) {
			return
		}

		time.Sleep(20 * time.Millisecond)
	}

	t.Fatalf("child %d outlived the timeout", pid)
}

func TestRunStderrTruncated(t *testing.T) {
	t.Parallel()

	got, err := box(t).Run(context.Background(), spec(t, "flood-stderr"))
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}

	if !got.StderrTruncated {
		t.Error("StderrTruncated = false, want true")
	}

	if len(got.Stderr) != 1<<10 {
		t.Errorf("len(Stderr) = %d, want %d", len(got.Stderr), 1<<10)
	}

	if diff := cmp.Diff("done\n", string(got.Stdout)); diff != "" {
		t.Errorf("stdout (-want +got):\n%s", diff)
	}
}

func TestRunScrubsEnv(t *testing.T) {
	t.Parallel()

	got, err := box(t).Run(context.Background(), spec(t, "env"))
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}

	// The shell adds its own bookkeeping variables; nothing else may appear.
	allowed := []string{"PATH", "HOME", "TMPDIR", "LC_ALL", "PWD", "OLDPWD", "SHLVL", "_"}

	for line := range strings.Lines(string(got.Stdout)) {
		key, _, _ := strings.Cut(line, "=")
		if !slices.Contains(allowed, key) {
			t.Errorf("variable %q reached the scanner", key)
		}
	}

	if strings.Contains(string(got.Stdout), canaryValue) {
		t.Error("the canary value reached the scanner")
	}
}

func TestRunAppliesLimits(t *testing.T) {
	t.Parallel()

	sp := spec(t, "limits")
	sp.Limits.CPUSeconds = 7

	got, err := box(t).Run(context.Background(), sp)
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}

	if diff := cmp.Diff("7\n0\n", string(got.Stdout)); diff != "" {
		t.Errorf("ulimit -t, -c (-want +got):\n%s", diff)
	}
}

func TestRunFileSizeLimit(t *testing.T) {
	t.Parallel()

	sp := spec(t, "fsize")
	sp.Limits.FileSizeBytes = 4096

	got, err := box(t).Run(context.Background(), sp)
	if err == nil && got.ExitCode == 0 {
		t.Fatal("a write past the file size limit succeeded")
	}
}

func TestRunRejectsBadSpec(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		mutate func(*Spec)
	}{
		{name: "relative path", mutate: func(s *Spec) { s.Path = "fake-scanner" }},
		{name: "relative dir", mutate: func(s *Spec) { s.Dir = "." }},
		{name: "no timeout", mutate: func(s *Spec) { s.Timeout = 0 }},
		{name: "no stdout cap", mutate: func(s *Spec) { s.MaxStdout = 0 }},
		{name: "no stderr cap", mutate: func(s *Spec) { s.MaxStderr = 0 }},
		{name: "no cpu limit", mutate: func(s *Spec) { s.Limits.CPUSeconds = 0 }},
		{name: "no memory limit", mutate: func(s *Spec) { s.Limits.MemoryBytes = 0 }},
		{name: "no file size limit", mutate: func(s *Spec) { s.Limits.FileSizeBytes = 0 }},
		{name: "no process limit", mutate: func(s *Spec) { s.Limits.Processes = 0 }},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			sp := spec(t, "ok", "x")
			tc.mutate(&sp)

			if _, err := box(t).Run(context.Background(), sp); !errors.Is(err, ErrBadSpec) {
				t.Fatalf("Run() error = %v, want %v", err, ErrBadSpec)
			}
		})
	}
}

func TestRunMissingBinary(t *testing.T) {
	t.Parallel()

	sp := spec(t, "ok", "x")
	sp.Path = filepath.Join(sp.Dir, "absent")

	if _, err := box(t).Run(context.Background(), sp); !errors.Is(err, ErrStart) {
		t.Fatalf("Run() error = %v, want %v", err, ErrStart)
	}
}

func TestIsolationReportsDegradation(t *testing.T) {
	t.Parallel()

	iso := box(t).Isolation()

	if runtime.GOOS == "darwin" {
		want := Isolation{Backend: BackendRlimits, Network: false, Filesystem: false, Degraded: iso.Degraded}
		if diff := cmp.Diff(want, iso); diff != "" {
			t.Errorf("Isolation (-want +got):\n%s", diff)
		}
	}

	if iso.Backend == BackendRlimits && len(iso.Degraded) == 0 {
		t.Error("rlimits backend reports no degradation")
	}

	if iso.Backend == BackendBubblewrap && (!iso.Network || !iso.Filesystem || len(iso.Degraded) != 0) {
		t.Errorf("bubblewrap isolation = %+v", iso)
	}
}

func TestHelperCallRoundTrip(t *testing.T) {
	t.Parallel()

	want := helperCall{
		limits: Limits{CPUSeconds: 1, MemoryBytes: 2, FileSizeBytes: 3, Processes: 4},
		env:    []string{"PATH=/usr/bin", "HOME=/tmp"},
		argv:   []string{"/bin/scanner", "--flag", "", "./--odd name"},
	}

	got, err := decodeHelper(want.encode()[1:])
	if err != nil {
		t.Fatalf("decodeHelper() error = %v", err)
	}

	if diff := cmp.Diff(want, got, cmp.AllowUnexported(helperCall{})); diff != "" {
		t.Errorf("round trip (-want +got):\n%s", diff)
	}
}

func TestDecodeHelperRejects(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		args []string
	}{
		{name: "empty", args: nil},
		{name: "short", args: []string{"1", "2", "3"}},
		{name: "limit not a number", args: []string{"x", "2", "3", "4", "0", "/bin/a"}},
		{name: "negative env count", args: []string{"1", "2", "3", "4", "-1", "/bin/a"}},
		{name: "env count too large", args: []string{"1", "2", "3", "4", "9", "/bin/a"}},
		{name: "no command", args: []string{"1", "2", "3", "4", "1", "A=b"}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if _, err := decodeHelper(tc.args); !errors.Is(err, ErrBadSpec) {
				t.Fatalf("decodeHelper() error = %v, want %v", err, ErrBadSpec)
			}
		})
	}
}

func TestBwrapArgs(t *testing.T) {
	t.Parallel()

	args := bwrapArgs("/opt/bin/zizmor", "/tmp/tree")

	for _, flag := range []string{"--unshare-net", "--unshare-pid", "--die-with-parent", "--new-session"} {
		if !slices.Contains(args, flag) {
			t.Errorf("missing %s", flag)
		}
	}

	joined := strings.Join(args, " ")

	for _, want := range []string{
		"--ro-bind /opt/bin/zizmor /opt/bin/zizmor",
		"--ro-bind /tmp/tree " + workDir,
		"--chdir " + workDir,
		"--tmpfs /tmp",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("args lack %q: %s", want, joined)
		}
	}

	if slices.Contains(args, "--share-net") {
		t.Error("args share the network")
	}
}

func TestCappedBuffer(t *testing.T) {
	t.Parallel()

	calls := 0
	c := cappedBuffer{limit: 4, onOver: func() { calls++ }}

	for _, chunk := range []string{"ab", "cdef", "gh"} {
		n, err := c.Write([]byte(chunk))
		if err != nil || n != len(chunk) {
			t.Fatalf("Write(%q) = %d, %v", chunk, n, err)
		}
	}

	if diff := cmp.Diff("abcd", string(c.buf)); diff != "" {
		t.Errorf("buf (-want +got):\n%s", diff)
	}

	if !c.over || calls != 1 {
		t.Errorf("over = %v, calls = %d, want true, 1", c.over, calls)
	}
}
