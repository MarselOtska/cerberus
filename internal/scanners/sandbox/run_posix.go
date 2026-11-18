//go:build linux || darwin

package sandbox

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// waitDelay is how long a killed scanner's output pipes may stay open before
// they are closed on it.
const waitDelay = 2 * time.Second

// Run starts the scanner, waits for it and returns its output. Any error
// means the scanner did not finish cleanly and its output must not be used.
func (s *Sandbox) Run(ctx context.Context, spec Spec) (Result, error) {
	if err := spec.validate(); err != nil {
		return Result{}, err
	}

	target, err := filepath.EvalSymlinks(spec.Path)
	if err != nil {
		return Result{}, ErrStart
	}

	scratch, err := os.MkdirTemp("", "cerberus-sandbox-")
	if err != nil {
		return Result{}, ErrStart
	}
	defer func() { _ = os.RemoveAll(scratch) }()

	runCtx, cancel := context.WithTimeout(ctx, spec.Timeout)
	defer cancel()

	stdout := &cappedBuffer{buf: nil, limit: spec.MaxStdout, over: false, onOver: cancel}
	stderr := &cappedBuffer{buf: nil, limit: spec.MaxStderr, over: false, onOver: nil}

	cmd := s.command(runCtx, target, spec, scratch)
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	if err := cmd.Start(); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return Result{}, fmt.Errorf("sandbox: %w", ctxErr)
		}

		return Result{}, ErrStart
	}

	waitErr := cmd.Wait()

	// The leader is gone; this reaches whatever it left in its group.
	_ = killGroup(cmd.Process.Pid)

	code, err := outcome(ctx, runCtx, stdout.over, waitErr)
	if err != nil {
		return Result{}, err
	}

	return Result{
		Stdout:          stdout.buf,
		Stderr:          stderr.buf,
		StderrTruncated: stderr.over,
		ExitCode:        code,
		Isolation:       s.isolation,
	}, nil
}

// command builds parent -> helper -> (bubblewrap ->) scanner. The helper
// applies the rlimits before anything confined runs, and bubblewrap inherits
// them. The helper's own environment is empty.
func (s *Sandbox) command(ctx context.Context, target string, spec Spec, scratch string) *exec.Cmd {
	argv := append([]string{target}, spec.Args...)
	env := baseEnv(scratch)

	if s.bwrap != "" {
		argv = append(append([]string{s.bwrap}, bwrapArgs(target, spec.Dir)...), argv...)
		env = baseEnv("/tmp")
	}

	call := helperCall{limits: spec.Limits, env: env, argv: argv}

	//nolint:gosec // G204: the binary is this executable; the helper's arguments are built above.
	cmd := exec.CommandContext(ctx, s.self, call.encode()...)
	cmd.Dir = spec.Dir
	cmd.Env = []string{}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.WaitDelay = waitDelay
	cmd.Cancel = func() error { return killGroup(cmd.Process.Pid) }

	return cmd
}

// outcome turns the way a run ended into an exit code or an error. The cap is
// checked first because going over it is what cancels the run.
func outcome(parent, run context.Context, over bool, waitErr error) (int, error) {
	if over {
		return 0, ErrOutputLimit
	}

	if waitErr == nil {
		return 0, nil
	}

	if err := parent.Err(); err != nil {
		return 0, fmt.Errorf("sandbox: %w", err)
	}

	if errors.Is(run.Err(), context.DeadlineExceeded) {
		return 0, ErrTimeout
	}

	var exitErr *exec.ExitError
	if !errors.As(waitErr, &exitErr) {
		return 0, ErrCrashed
	}

	if status, ok := exitErr.Sys().(syscall.WaitStatus); ok && status.Signaled() {
		return 0, ErrCrashed
	}

	if exitErr.ExitCode() == helperExit {
		return 0, ErrStart
	}

	return exitErr.ExitCode(), nil
}

// killGroup kills the scanner's process group. Setsid made its pid the group
// id, so a child the scanner started dies with it.
func killGroup(pid int) error {
	if err := syscall.Kill(-pid, syscall.SIGKILL); err != nil {
		return os.ErrProcessDone
	}

	return nil
}

// HelperMain must be the first call in main, and in TestMain of any test
// binary that runs a Sandbox. In the re-executed helper it applies the limits
// and replaces itself with the scanner, so it does not return there. In every
// other process it returns at once.
func HelperMain() {
	if len(os.Args) < 2 || os.Args[1] != helperMarker {
		return
	}

	confineAndExec(os.Args[2:])

	// Reaching this line means the scanner was not started under its limits.
	os.Exit(helperExit)
}

// confineAndExec returns only when it could not start the confined scanner.
func confineAndExec(args []string) {
	call, err := decodeHelper(args)
	if err != nil {
		return
	}

	for _, l := range rlimits(call.limits) {
		if !lower(l.resource, l.value) {
			return
		}
	}

	//nolint:gosec // G204: the command was built by Run in the parent process.
	_ = syscall.Exec(call.argv[0], call.argv, call.env)
}

type rlimit struct {
	resource int
	value    uint64
}

// rlimits lists every limit this platform enforces. Core dumps are off because
// a scanner's memory holds the files it read.
func rlimits(l Limits) []rlimit {
	return append(memoryLimit(l),
		rlimit{resource: unix.RLIMIT_CPU, value: l.CPUSeconds},
		rlimit{resource: unix.RLIMIT_FSIZE, value: l.FileSizeBytes},
		rlimit{resource: unix.RLIMIT_NPROC, value: l.Processes},
		rlimit{resource: unix.RLIMIT_CORE, value: 0},
	)
}

// lower sets both the soft and the hard limit, so the scanner cannot raise
// them back. A limit the machine already holds lower stays where it is.
func lower(resource int, value uint64) bool {
	var current unix.Rlimit
	if err := unix.Getrlimit(resource, &current); err != nil {
		return false
	}

	v := min(value, current.Max)

	return unix.Setrlimit(resource, &unix.Rlimit{Cur: v, Max: v}) == nil
}
