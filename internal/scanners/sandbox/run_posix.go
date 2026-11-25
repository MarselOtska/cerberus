//go:build linux || darwin

package sandbox

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// waitDelay is how long a scanner's output pipes may stay open after it exited
// before they are closed on whatever still holds them.
const waitDelay = 2 * time.Second

// pipeCount is stdout and stderr.
const pipeCount = 2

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

	pipes, err := openPipes()
	if err != nil {
		return Result{}, err
	}

	cmd := s.command(runCtx, target, spec, scratch)
	cmd.Stdout = pipes.stdoutW
	cmd.Stderr = pipes.stderrW

	if err := cmd.Start(); err != nil {
		pipes.closeWriters()
		pipes.closeReaders()

		if ctxErr := ctx.Err(); ctxErr != nil {
			return Result{}, fmt.Errorf("sandbox: %w", ctxErr)
		}

		return Result{}, ErrStart
	}

	pipes.closeWriters()

	copied := pipes.collect(stdout, stderr)
	waitErr := cmd.Wait()
	held := !pipes.drain(copied)

	// The leader is gone; this reaches whatever it left in its group.
	_ = killGroup(cmd.Process.Pid)

	code, err := outcome(ctx, runCtx, stdout.over, held, waitErr)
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

// command builds parent -> helper -> scanner. The helper applies the limits
// and Landlock to itself before it becomes the scanner. Its own environment is
// empty.
func (s *Sandbox) command(ctx context.Context, target string, spec Spec, scratch string) *exec.Cmd {
	call := helperCall{
		limits: spec.Limits,
		paths:  confinePaths{binary: target, input: spec.Dir, scratch: scratch, readOnly: spec.ReadOnly, listDirs: spec.ListDirs},
		env:    baseEnv(scratch),
		argv:   append([]string{target}, spec.Args...),
	}

	//nolint:gosec // G204: the binary is this executable; the helper's arguments are built above.
	cmd := exec.CommandContext(ctx, s.self, call.encode()...)
	cmd.Dir = spec.Dir
	cmd.Env = []string{}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.WaitDelay = waitDelay
	cmd.Cancel = func() error { return killGroup(cmd.Process.Pid) }

	return cmd
}

// outputPipes carry a scanner's stdout and stderr. Run owns them because
// exec.Cmd reports ErrWaitDelay only after a clean exit: behind a non-zero exit
// code, a process left holding the output would look like a finished scanner.
type outputPipes struct {
	stdoutR, stdoutW, stderrR, stderrW *os.File
}

func openPipes() (outputPipes, error) {
	stdoutR, stdoutW, err := os.Pipe()
	if err != nil {
		return outputPipes{}, ErrStart
	}

	stderrR, stderrW, err := os.Pipe()
	if err != nil {
		_ = stdoutR.Close()
		_ = stdoutW.Close()

		return outputPipes{}, ErrStart
	}

	return outputPipes{stdoutR: stdoutR, stdoutW: stdoutW, stderrR: stderrR, stderrW: stderrW}, nil
}

func (p outputPipes) closeWriters() {
	_ = p.stdoutW.Close()
	_ = p.stderrW.Close()
}

func (p outputPipes) closeReaders() {
	_ = p.stdoutR.Close()
	_ = p.stderrR.Close()
}

// collect copies both pipes and sends one result per pipe when it ends.
func (p outputPipes) collect(stdout, stderr io.Writer) <-chan error {
	copied := make(chan error, pipeCount)

	go func() {
		_, err := io.Copy(stdout, p.stdoutR)
		copied <- err
	}()

	go func() {
		_, err := io.Copy(stderr, p.stderrR)
		copied <- err
	}()

	return copied
}

// drain waits for both copies and closes the pipes. It reports false when a pipe
// stayed open past waitDelay or a copy failed, because the output may then be
// incomplete. Both copies have ended when it returns, so the buffers are safe to
// read.
func (p outputPipes) drain(copied <-chan error) bool {
	timer := time.NewTimer(waitDelay)
	defer timer.Stop()

	clean := true

	for pending := pipeCount; pending > 0; {
		select {
		case err := <-copied:
			pending--
			clean = clean && err == nil
		case <-timer.C:
			clean = false

			p.closeReaders()
		}
	}

	p.closeReaders()

	return clean
}

// outcome turns the way a run ended into an exit code or an error. The cap is
// checked first because going over it is what cancels the run. held means the
// output did not end with the scanner, whatever its exit code says.
func outcome(parent, run context.Context, over, held bool, waitErr error) (int, error) {
	if over {
		return 0, ErrOutputLimit
	}

	if waitErr == nil && !held {
		return 0, nil
	}

	if err := parent.Err(); err != nil {
		return 0, fmt.Errorf("sandbox: %w", err)
	}

	if errors.Is(run.Err(), context.DeadlineExceeded) {
		return 0, ErrTimeout
	}

	if held {
		return 0, ErrCrashed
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

	if !lowerAll(rlimits(call.limits)) {
		return
	}

	// A kernel that has Landlock and fails to apply it stops the scan here.
	if err := confine(call.paths); err != nil {
		return
	}

	// The address space limit comes last: under it this Go process could no
	// longer map memory, and a race-enabled build already maps far more.
	if !lowerAll(memoryLimit(call.limits)) {
		return
	}

	//nolint:gosec // G204: the command was built by Run in the parent process.
	_ = syscall.Exec(call.argv[0], call.argv, call.env)
}

type rlimit struct {
	resource int
	value    uint64
}

// rlimits lists the limits every platform enforces. Core dumps are off because
// a scanner's memory holds the files it read.
func rlimits(l Limits) []rlimit {
	return []rlimit{
		{resource: unix.RLIMIT_CPU, value: l.CPUSeconds},
		{resource: unix.RLIMIT_FSIZE, value: l.FileSizeBytes},
		{resource: unix.RLIMIT_NPROC, value: l.Processes},
		{resource: unix.RLIMIT_CORE, value: 0},
	}
}

func lowerAll(limits []rlimit) bool {
	for _, l := range limits {
		if !lower(l.resource, l.value) {
			return false
		}
	}

	return true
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
