package scanners

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/MarselOtska/cerberus/internal/scanners/sandbox"
)

// The stderr texts are what zizmor 1.29.0 printed for each case.
func TestIsRefusal(t *testing.T) {
	t.Parallel()

	const (
		file   = ".github/workflows/a.yml"
		fatal  = "fatal: no audit was performed\n"
		loaded = "failed to load file://./.github/workflows/a.yml as workflow\n\nCaused by:\n    0: "
	)

	tests := []struct {
		name   string
		code   int
		stdout string
		stderr string
		want   bool
	}{
		{name: "invalid yaml", code: 1, stderr: fatal + loaded + "invalid YAML syntax: did not find expected node\n", want: true},
		{name: "after a banner", code: 1, stderr: "zizmor v1.29.0\n" + fatal + loaded + "invalid YAML syntax: x\n", want: true},
		{name: "schema", code: 1, stderr: fatal + loaded + "input does not match expected validation schema\n    1: x\n", want: true},
		{name: "not utf-8", code: 1, stderr: fatal + loaded + "I/O error: stream did not contain valid UTF-8\n    1: x\n", want: true},
		{name: "as an action", code: 1, stderr: fatal + "failed to load file://./.github/workflows/a.yml as action\n\nCaused by:\n    0: invalid YAML syntax: x\n", want: true},
		{name: "permission denied", code: 1, stderr: fatal + loaded + "I/O error: Permission denied (os error 13)\n"},
		{name: "missing file", code: 1, stderr: fatal + "invalid input: ./.github/workflows/a.yml\n"},
		{name: "another file", code: 1, stderr: fatal + "failed to load file://./b.yml as workflow\n\nCaused by:\n    0: invalid YAML syntax: x\n"},
		{name: "a longer name", code: 1, stderr: fatal + "failed to load file://./.github/workflows/a.yml.bak as workflow\n\nCaused by:\n    0: invalid YAML syntax: x\n"},
		{name: "no fatal line", code: 1, stderr: loaded + "invalid YAML syntax: x\n"},
		{name: "silent", code: 1},
		{name: "with a report", code: 1, stdout: "{}", stderr: fatal + loaded + "invalid YAML syntax: x\n"},
		{name: "another exit code", code: 3, stderr: fatal + loaded + "invalid YAML syntax: x\n"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			res := sandbox.Result{ExitCode: tc.code, Stdout: []byte(tc.stdout), Stderr: []byte(tc.stderr)}
			if got := isRefusal(res, []string{file}); got != tc.want {
				t.Errorf("isRefusal() = %v, want %v", got, tc.want)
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
