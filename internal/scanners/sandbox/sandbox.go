// Package sandbox runs an external scanner binary with as little reach as the
// platform allows: a timeout, resource limits, a scrubbed environment, capped
// output and a process-group kill, plus network and filesystem isolation on
// Linux through Landlock. What a platform cannot enforce is reported in
// Isolation instead of being assumed. ADR 0006 records the model.
//
// Errors here are fixed text. A scanner reads attacker-controlled files, so
// its output and the paths around it never reach an error or a log (T10).
package sandbox

import (
	"errors"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

// The backends a Sandbox can run on.
const (
	// BackendLandlock confines the scanner with the Linux Landlock LSM on top
	// of the rlimits. Isolation says how much of it this kernel enforces.
	BackendLandlock = "landlock"
	// BackendRlimits applies only the timeout and rlimits.
	BackendRlimits = "rlimits"
)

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
	// Dir is the absolute working directory, read-only under Landlock.
	Dir string
	// ReadOnly lists further absolute, clean directories the scanner may read,
	// such as an offline vulnerability database. It may be empty.
	ReadOnly []string
	// ListDirs lets the scanner open and list every directory, though not read
	// the files in them. osv-scanner 2.7.1 opens / as an os.Root and walks down
	// to each lockfile, so it cannot read one without this.
	ListDirs  bool
	Timeout   time.Duration
	Limits    Limits
	MaxStdout int64
	MaxStderr int64
}

// maxReadOnly bounds Spec.ReadOnly. No scanner needs more than one extra
// directory, and a short list keeps the helper's argv easy to check.
const maxReadOnly = 4

func (s Spec) validate() error {
	l := s.Limits

	if !filepath.IsAbs(s.Path) || !filepath.IsAbs(s.Dir) || s.Timeout <= 0 ||
		s.MaxStdout <= 0 || s.MaxStderr <= 0 ||
		!validLimit(l.CPUSeconds) || !validLimit(l.MemoryBytes) ||
		!validLimit(l.FileSizeBytes) || !validLimit(l.Processes) {
		return ErrBadSpec
	}

	if !validReadOnly(s.ReadOnly) {
		return ErrBadSpec
	}

	return nil
}

// validReadOnly accepts absolute, clean directories other than the root, which
// would grant the whole file system.
func validReadOnly(dirs []string) bool {
	if len(dirs) > maxReadOnly {
		return false
	}

	for _, d := range dirs {
		if !filepath.IsAbs(d) || filepath.Clean(d) != d || d == string(filepath.Separator) {
			return false
		}
	}

	return true
}

// validLimit accepts a limit the kernel will enforce. Zero is no limit at all,
// and from MaxInt64 up a value can read as RLIM_INFINITY, which is 1<<63-1 on
// macOS and 1<<64-1 on Linux.
func validLimit(v uint64) bool {
	return v != 0 && v < math.MaxInt64
}

// Isolation is what a Sandbox enforces on this machine.
type Isolation struct {
	Backend string
	// ABI is the kernel's Landlock ABI version, 0 when it has none.
	ABI int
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
	isolation Isolation
}

// New probes what this machine can enforce.
func New() (*Sandbox, error) {
	self, err := os.Executable()
	if err != nil {
		return nil, ErrStart
	}

	return &Sandbox{self: self, isolation: probe()}, nil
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

// confinePaths are the paths a confined scanner may reach beyond the system
// directories.
type confinePaths struct {
	// binary is the resolved scanner binary, the one file granted outside the
	// input: a directory would also grant whatever is installed beside it.
	binary string
	// input is the root of the files under review, read-only.
	input string
	// scratch is the scanner's HOME and TMPDIR, the one place it may write.
	scratch string
	// readOnly are further directories the scanner may read, from Spec.ReadOnly.
	readOnly []string
	// listDirs grants listing every directory, from Spec.ListDirs.
	listDirs bool
}

// helperCall is what the re-executed binary needs. It travels in argv because
// the helper may not read its environment, and holds no secret: the values
// are limits, paths, the fixed environment and the scanner's command line.
type helperCall struct {
	limits Limits
	paths  confinePaths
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
		h.paths.binary,
		h.paths.input,
		h.paths.scratch,
		strconv.FormatBool(h.paths.listDirs),
		strconv.Itoa(len(h.paths.readOnly)),
	}
	out = append(out, h.paths.readOnly...)
	out = append(out, strconv.Itoa(len(h.env)))
	out = append(out, h.env...)

	return append(out, h.argv...)
}

// decodeHelper reads the arguments after the marker.
func decodeHelper(args []string) (helperCall, error) {
	const (
		numbers = 4
		paths   = 3
		fixed   = numbers + paths + 2
	)

	// The list flag follows the fixed paths, then the read-only count and those
	// paths, then the environment count: a vector too short for any of them is
	// refused.
	if len(args) < fixed+1 {
		return helperCall{}, ErrBadSpec
	}

	values := make([]uint64, numbers)

	for i := range values {
		v, err := strconv.ParseUint(args[i], 10, 64)
		if err != nil || !validLimit(v) {
			return helperCall{}, ErrBadSpec
		}

		values[i] = v
	}

	flag := args[numbers+paths]
	if flag != "true" && flag != "false" {
		return helperCall{}, ErrBadSpec
	}

	readOnly, rest, ok := counted(args[fixed-1:])
	if !ok || !validReadOnly(readOnly) {
		return helperCall{}, ErrBadSpec
	}

	env, argv, ok := counted(rest)
	if !ok || len(argv) == 0 {
		return helperCall{}, ErrBadSpec
	}

	return helperCall{
		limits: Limits{CPUSeconds: values[0], MemoryBytes: values[1], FileSizeBytes: values[2], Processes: values[3]},
		paths: confinePaths{
			binary: args[numbers], input: args[numbers+1], scratch: args[numbers+2],
			readOnly: readOnly, listDirs: flag == "true",
		},
		env:  env,
		argv: argv,
	}, nil
}

// counted splits a decimal count off the front of args and returns that many
// values and what follows them.
func counted(args []string) (values, rest []string, ok bool) {
	if len(args) == 0 {
		return nil, nil, false
	}

	n, err := strconv.Atoi(args[0])
	if err != nil || n < 0 || n > len(args)-1 {
		return nil, nil, false
	}

	return args[1 : 1+n], args[1+n:], true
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
