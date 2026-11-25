//go:build linux || darwin

package sandbox

import (
	"context"
	"errors"
	"math"
	"net"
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

	if len(os.Args) > 2 && os.Args[1] == probeMarker {
		os.Exit(runProbe(os.Args[2], os.Args[3:]))
	}

	if err := os.Setenv(canaryKey, canaryValue); err != nil {
		os.Exit(1)
	}

	goleak.VerifyTestMain(m)
}

// probeMarker makes the test binary act as a scanner that tries one operation
// from inside the sandbox.
const probeMarker = "__cerberus_sandbox_probe__"

// The exit codes of a probe. Anything else means the probe itself went wrong.
const (
	probeAllowed = 0
	probeDenied  = 3
	probeBroken  = 4
)

func runProbe(op string, args []string) int {
	var err error

	switch {
	case op == "connect" && len(args) == 1:
		var conn net.Conn

		//nolint:gosec // G704: the probe exists to try this connection under the sandbox.
		conn, err = net.DialTimeout("tcp", args[0], 5*time.Second)
		if err == nil {
			_ = conn.Close()
		}
	case op == "write" && len(args) == 1:
		//nolint:gosec // G703: the probe exists to try this write under the sandbox.
		err = os.WriteFile(args[0], []byte("x"), 0o600)
	case op == "write-scratch" && len(args) == 0:
		//nolint:gosec // G303: TMPDIR is the scratch directory of this one sandbox run.
		err = os.WriteFile(filepath.Join(os.TempDir(), "probe"), []byte("x"), 0o600)
	case op == "read" && len(args) == 1:
		//nolint:gosec // G703: the probe exists to try this read under the sandbox.
		_, err = os.ReadFile(args[0])
	case op == "list" && len(args) == 1:
		_, err = os.ReadDir(args[0])
	default:
		return probeBroken
	}

	switch {
	case err == nil:
		return probeAllowed
	case errors.Is(err, syscall.EACCES), errors.Is(err, syscall.EPERM):
		return probeDenied
	default:
		return probeBroken
	}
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

	s, err := New()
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
			args:    []string{"spawn", "pid"},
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
			name:    "child left holding stdout after a failing exit",
			args:    []string{"hold3"},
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

func TestRunCrash(t *testing.T) {
	t.Parallel()

	if _, err := box(t).Run(context.Background(), spec(t, "segv")); !errors.Is(err, ErrCrashed) {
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

// spawnedPid waits for the fake scanner to record its child's pid in the scratch
// directory, which exists only while the run lasts.
func spawnedPid(t *testing.T, name string) int {
	t.Helper()

	pattern := filepath.Join(os.TempDir(), "cerberus-sandbox-*", name)

	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		matches, err := filepath.Glob(pattern)
		if err != nil {
			t.Fatal(err)
		}

		for _, m := range matches {
			data, err := os.ReadFile(m)
			if err != nil {
				continue
			}

			if pid, err := strconv.Atoi(strings.TrimSpace(string(data))); err == nil {
				return pid
			}
		}

		time.Sleep(10 * time.Millisecond)
	}

	t.Fatal("the fake scanner recorded no pid")

	return 0
}

func TestRunKillsProcessGroup(t *testing.T) {
	t.Parallel()

	s := box(t)
	sp := spec(t)
	name := "pid-" + filepath.Base(sp.Dir)
	sp.Args = []string{"spawn", name}
	sp.Timeout = 3 * time.Second

	done := make(chan error, 1)

	go func() {
		_, err := s.Run(context.Background(), sp)
		done <- err
	}()

	pid := spawnedPid(t, name)

	if err := <-done; !errors.Is(err, ErrTimeout) {
		t.Fatalf("Run() error = %v, want %v", err, ErrTimeout)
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
		{name: "cpu limit means unlimited", mutate: func(s *Spec) { s.Limits.CPUSeconds = math.MaxUint64 }},
		{name: "memory limit means unlimited", mutate: func(s *Spec) { s.Limits.MemoryBytes = math.MaxInt64 }},
		{name: "file size limit out of range", mutate: func(s *Spec) { s.Limits.FileSizeBytes = math.MaxInt64 + 1 }},
		{name: "process limit means unlimited", mutate: func(s *Spec) { s.Limits.Processes = math.MaxUint64 }},
		{name: "relative read-only path", mutate: func(s *Spec) { s.ReadOnly = []string{"db"} }},
		{name: "unclean read-only path", mutate: func(s *Spec) { s.ReadOnly = []string{"/opt/../etc"} }},
		{name: "root as read-only path", mutate: func(s *Spec) { s.ReadOnly = []string{"/"} }},
		{name: "too many read-only paths", mutate: func(s *Spec) { s.ReadOnly = []string{"/a", "/b", "/c", "/d", "/e"} }},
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

	if iso.Backend == BackendLandlock && iso.ABI >= 4 && (!iso.Network || !iso.Filesystem || len(iso.Degraded) != 0) {
		t.Errorf("landlock isolation = %+v", iso)
	}
}

// A directory grant would hand a scanner everything installed beside it.
func TestCommandGrantsTheBinaryAlone(t *testing.T) {
	t.Parallel()

	const target = "/opt/tools/bin/zizmor"

	sp := Spec{Dir: "/tmp/in", Limits: Limits{CPUSeconds: 1, MemoryBytes: 2, FileSizeBytes: 3, Processes: 4}}
	cmd := box(t).command(t.Context(), target, sp, "/tmp/scratch")

	call, err := decodeHelper(cmd.Args[2:])
	if err != nil {
		t.Fatalf("decodeHelper() error = %v", err)
	}

	if call.paths.binary != target {
		t.Errorf("granted path = %q, want the binary %q", call.paths.binary, target)
	}
}

// The read-only paths of a spec reach the helper, and nothing else is added.
func TestCommandGrantsReadOnlyPaths(t *testing.T) {
	t.Parallel()

	sp := Spec{Dir: "/tmp/in", ReadOnly: []string{"/var/db/osv"}, Limits: Limits{CPUSeconds: 1, MemoryBytes: 2, FileSizeBytes: 3, Processes: 4}}
	cmd := box(t).command(t.Context(), "/opt/tools/bin/osv-scanner", sp, "/tmp/scratch")

	call, err := decodeHelper(cmd.Args[2:])
	if err != nil {
		t.Fatalf("decodeHelper() error = %v", err)
	}

	if diff := cmp.Diff([]string{"/var/db/osv"}, call.paths.readOnly); diff != "" {
		t.Errorf("read-only paths (-want +got):\n%s", diff)
	}
}

func TestHelperCallRoundTrip(t *testing.T) {
	t.Parallel()

	// Both values of listDirs, so a decoder that always returns one fails.
	for _, listDirs := range []bool{true, false} {
		want := helperCall{
			limits: Limits{CPUSeconds: 1, MemoryBytes: 2, FileSizeBytes: 3, Processes: 4},
			paths: confinePaths{
				binary: "/opt/bin/scanner", input: "/tmp/in", scratch: "/tmp/scratch",
				readOnly: []string{"/var/db/osv", "/opt/data"}, listDirs: listDirs,
			},
			env:  []string{"PATH=/usr/bin", "HOME=/tmp"},
			argv: []string{"/bin/scanner", "--flag", "", "./--odd name"},
		}

		got, err := decodeHelper(want.encode()[1:])
		if err != nil {
			t.Fatalf("decodeHelper(listDirs=%v) error = %v", listDirs, err)
		}

		if diff := cmp.Diff(want, got, cmp.AllowUnexported(helperCall{}, confinePaths{})); diff != "" {
			t.Errorf("round trip listDirs=%v (-want +got):\n%s", listDirs, diff)
		}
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
		{name: "limit not a number", args: []string{"x", "2", "3", "4", "/b", "/i", "/s", "false", "0", "0", "/bin/a"}},
		{name: "zero cpu limit", args: []string{"0", "2", "3", "4", "/b", "/i", "/s", "false", "0", "0", "/bin/a"}},
		{name: "zero memory limit", args: []string{"1", "0", "3", "4", "/b", "/i", "/s", "false", "0", "0", "/bin/a"}},
		{name: "zero file size limit", args: []string{"1", "2", "0", "4", "/b", "/i", "/s", "false", "0", "0", "/bin/a"}},
		{name: "zero process limit", args: []string{"1", "2", "3", "0", "/b", "/i", "/s", "false", "0", "0", "/bin/a"}},
		{name: "limit is rlim infinity on linux", args: []string{"18446744073709551615", "2", "3", "4", "/b", "/i", "/s", "false", "0", "0", "/bin/a"}},
		{name: "limit is rlim infinity on darwin", args: []string{"1", "9223372036854775807", "3", "4", "/b", "/i", "/s", "false", "0", "0", "/bin/a"}},
		{name: "limit past int64", args: []string{"1", "2", "9223372036854775808", "4", "/b", "/i", "/s", "false", "0", "0", "/bin/a"}},
		{name: "limit past uint64", args: []string{"1", "2", "3", "18446744073709551616", "/b", "/i", "/s", "false", "0", "0", "/bin/a"}},
		{name: "negative env count", args: []string{"1", "2", "3", "4", "/b", "/i", "/s", "false", "0", "-1", "/bin/a"}},
		{name: "env count too large", args: []string{"1", "2", "3", "4", "/b", "/i", "/s", "false", "0", "9", "/bin/a"}},
		{name: "no command", args: []string{"1", "2", "3", "4", "/b", "/i", "/s", "false", "0", "1", "A=b"}},
		{name: "negative read-only count", args: []string{"1", "2", "3", "4", "/b", "/i", "/s", "false", "-1", "0", "/bin/a"}},
		{name: "read-only count too large", args: []string{"1", "2", "3", "4", "/b", "/i", "/s", "false", "9", "0", "/bin/a"}},
		{name: "read-only count past the limit", args: []string{"1", "2", "3", "4", "/b", "/i", "/s", "false", "5", "/1", "/2", "/3", "/4", "/5", "0", "/bin/a"}},
		{name: "list flag not a bool", args: []string{"1", "2", "3", "4", "/b", "/i", "/s", "1", "0", "0", "/bin/a"}},
		{name: "relative read-only path", args: []string{"1", "2", "3", "4", "/b", "/i", "/s", "false", "1", "db", "0", "/bin/a"}},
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
