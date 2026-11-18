// Package sandbox runs an external scanner binary with as little reach as the
// platform allows: a timeout, resource limits, a scrubbed environment, capped
// output and a process-group kill, plus network and filesystem isolation on
// Linux through bubblewrap. What a platform cannot enforce is reported in
// Isolation instead of being assumed. ADR 0006 records the model.
//
// Errors here are fixed text. A scanner reads attacker-controlled files, so
// its output and the paths around it never reach an error or a log (T10).
package sandbox

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

// The backends a Sandbox can run on.
const (
	// BackendBubblewrap isolates network and filesystem and applies rlimits.
	BackendBubblewrap = "bubblewrap"
	// BackendRlimits applies only the timeout and rlimits.
	BackendRlimits = "rlimits"
)

// workDir is where Spec.Dir appears inside the bubblewrap sandbox.
const workDir = "/work"

// helperExit is the exit code of a helper that could not confine the scanner.
// Run reports it as ErrStart, so a limit that failed to apply stops the scan.
const helperExit = 125

// helperMarker is argv[1] of the re-executed binary that applies the limits.
const helperMarker = "__cerberus_sandbox_helper__"

// The errors Run returns. A caller decides how to fail on them; for a scan
// every one of them fails closed (D6).
var (
	// ErrBadSpec means the Spec leaves out a limit or is not absolute.
	ErrBadSpec = errors.New("sandbox: invalid spec")
	// ErrStart means the scanner could not be started or confined.
	ErrStart = errors.New("sandbox: could not start scanner")
	// ErrTimeout means the scanner ran past Spec.Timeout and was killed.
	ErrTimeout = errors.New("sandbox: scanner timed out")
	// ErrOutputLimit means stdout passed Spec.MaxStdout and the scanner was
	// killed. Truncated output could hide findings, so it is never parsed.
	ErrOutputLimit = errors.New("sandbox: scanner output exceeds the cap")
	// ErrCrashed means a signal killed the scanner, or it left a process
	// behind holding its output.
	ErrCrashed = errors.New("sandbox: scanner crashed")
	// ErrUnsupported means this platform cannot run scanners.
	ErrUnsupported = errors.New("sandbox: platform not supported")
)

// Limits are the rlimits a scanner runs under. Every field is required.
type Limits struct {
	CPUSeconds uint64
	// MemoryBytes is the address space limit. Linux only: see Isolation.
	MemoryBytes   uint64
	FileSizeBytes uint64
	// Processes is a fork-bomb backstop, not a budget: RLIMIT_NPROC counts
	// every process of the user, and on Linux every thread too.
	Processes uint64
}

// Spec is one scanner run. No field is optional.
type Spec struct {
	// Path is the absolute path of the binary.
	Path string
	Args []string
	// Dir is the absolute working directory, read-only under bubblewrap.
	Dir       string
	Timeout   time.Duration
	Limits    Limits
	MaxStdout int64
	MaxStderr int64
}

func (s Spec) validate() error {
	l := s.Limits

	if !filepath.IsAbs(s.Path) || !filepath.IsAbs(s.Dir) || s.Timeout <= 0 ||
		s.MaxStdout <= 0 || s.MaxStderr <= 0 ||
		l.CPUSeconds == 0 || l.MemoryBytes == 0 || l.FileSizeBytes == 0 || l.Processes == 0 {
		return ErrBadSpec
	}

	return nil
}

// Isolation is what a Sandbox enforces on this machine.
type Isolation struct {
	Backend string
	// Network is true when the scanner has no network.
	Network bool
	// Filesystem is true when the scanner sees only what it was given.
	Filesystem bool
	// Degraded lists, in fixed text, each protection this machine lacks.
	Degraded []string
}

// Result is a scanner that ran to an exit code. The exit code is the caller's
// to judge: a scanner may use a non-zero code to report findings.
type Result struct {
	// Stdout and Stderr are attacker-influenced bytes. Parse them as
	// untrusted input and never log them.
	Stdout, Stderr  []byte
	StderrTruncated bool
	ExitCode        int
	Isolation       Isolation
}

// Sandbox runs scanners under the isolation probed when it was created.
type Sandbox struct {
	self      string
	bwrap     string
	isolation Isolation
}

// New probes what this machine can enforce.
func New(ctx context.Context) (*Sandbox, error) {
	self, err := os.Executable()
	if err != nil {
		return nil, ErrStart
	}

	bwrap, isolation := probe(ctx)

	return &Sandbox{self: self, bwrap: bwrap, isolation: isolation}, nil
}

// Isolation reports what runs on this Sandbox are confined by.
func (s *Sandbox) Isolation() Isolation {
	return s.isolation
}

// baseEnv is the whole environment a scanner sees. Nothing is inherited, so
// tokens in the caller's environment cannot reach it.
func baseEnv(home string) []string {
	return []string{"PATH=/usr/bin:/bin", "HOME=" + home, "TMPDIR=" + home, "LC_ALL=C"}
}

// bwrapArgs confines a scanner to the system directories, its own binary and
// a read-only view of dir. /etc is left out apart from the linker cache, since
// hosts keep credentials there.
func bwrapArgs(target, dir string) []string {
	args := []string{
		"--unshare-user-try", "--unshare-ipc", "--unshare-pid", "--unshare-net",
		"--unshare-uts", "--unshare-cgroup-try",
		"--die-with-parent", "--new-session", "--cap-drop", "ALL",
	}

	for _, p := range []string{"/usr", "/lib", "/lib64", "/bin", "/sbin", "/etc/ld.so.cache"} {
		args = append(args, "--ro-bind-try", p, p)
	}

	return append(args,
		"--ro-bind", target, target,
		"--ro-bind", dir, workDir,
		"--proc", "/proc",
		"--dev", "/dev",
		"--tmpfs", "/tmp",
		"--chdir", workDir,
	)
}

// helperCall is what the re-executed binary needs. It travels in argv because
// the helper may not read its environment, and holds no secret: the values
// are limits, the fixed environment and the scanner's command line.
type helperCall struct {
	limits Limits
	env    []string
	argv   []string
}

func (h helperCall) encode() []string {
	out := []string{
		helperMarker,
		strconv.FormatUint(h.limits.CPUSeconds, 10),
		strconv.FormatUint(h.limits.MemoryBytes, 10),
		strconv.FormatUint(h.limits.FileSizeBytes, 10),
		strconv.FormatUint(h.limits.Processes, 10),
		strconv.Itoa(len(h.env)),
	}
	out = append(out, h.env...)

	return append(out, h.argv...)
}

// decodeHelper reads the arguments after the marker.
func decodeHelper(args []string) (helperCall, error) {
	const fixed = 5

	if len(args) < fixed {
		return helperCall{}, ErrBadSpec
	}

	values := make([]uint64, fixed-1)

	for i := range values {
		v, err := strconv.ParseUint(args[i], 10, 64)
		if err != nil {
			return helperCall{}, ErrBadSpec
		}

		values[i] = v
	}

	count, err := strconv.Atoi(args[fixed-1])
	if err != nil || count < 0 || count >= len(args)-fixed {
		return helperCall{}, ErrBadSpec
	}

	rest := args[fixed:]

	return helperCall{
		limits: Limits{CPUSeconds: values[0], MemoryBytes: values[1], FileSizeBytes: values[2], Processes: values[3]},
		env:    rest[:count],
		argv:   rest[count:],
	}, nil
}

// cappedBuffer keeps the first limit bytes and swallows the rest, so a noisy
// scanner never blocks on a full pipe. onOver runs once, on the first byte
// past the limit.
type cappedBuffer struct {
	buf    []byte
	limit  int64
	over   bool
	onOver func()
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	room := c.limit - int64(len(c.buf))
	if int64(len(p)) <= room {
		c.buf = append(c.buf, p...)

		return len(p), nil
	}

	c.buf = append(c.buf, p[:room]...)

	if !c.over {
		c.over = true

		if c.onOver != nil {
			c.onOver()
		}
	}

	return len(p), nil
}
