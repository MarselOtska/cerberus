package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestRun(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		args       []string
		wantCode   int
		wantStdout string
		wantStderr string
	}{
		{name: "version", args: []string{"version"}, wantCode: exitOK, wantStdout: "cerberus ", wantStderr: ""},
		{name: "no args", args: nil, wantCode: exitUsage, wantStdout: "", wantStderr: "usage:"},
		{name: "unknown", args: []string{"nope"}, wantCode: exitUsage, wantStdout: "", wantStderr: "usage:"},
		{name: "version extra arg", args: []string{"version", "x"}, wantCode: exitUsage, wantStdout: "", wantStderr: "usage:"},
		{name: "dash version", args: []string{"--version"}, wantCode: exitOK, wantStdout: "cerberus ", wantStderr: ""},
		{name: "single dash version", args: []string{"-version"}, wantCode: exitOK, wantStdout: "cerberus ", wantStderr: ""},
		{name: "dash version extra arg", args: []string{"--version", "x"}, wantCode: exitUsage, wantStdout: "", wantStderr: "usage:"},
		{name: "help", args: []string{"help"}, wantCode: exitOK, wantStdout: "usage:", wantStderr: ""},
		{name: "dash help", args: []string{"--help"}, wantCode: exitOK, wantStdout: "usage:", wantStderr: ""},
		{name: "scan help", args: []string{"scan", "-h"}, wantCode: exitOK, wantStdout: "", wantStderr: "usage:"},
		{
			name: "scan unknown flag", args: []string{"scan", "--nope"},
			wantCode: exitUsage, wantStdout: "", wantStderr: "flag provided but not defined",
		},
		{
			name: "scan bad fail-on", args: []string{"scan", "--fail-on", "critical"},
			wantCode: exitUsage, wantStdout: "", wantStderr: "cerberus: --fail-on must be high, medium, low or none\nusage:",
		},
		{name: "scan extra arg", args: []string{"scan", "main"}, wantCode: exitUsage, wantStdout: "", wantStderr: "usage:"},
		{name: "scan zero timeout", args: []string{"scan", "--timeout", "0s"}, wantCode: exitUsage, wantStdout: "", wantStderr: "usage:"},
		{name: "replay no dir", args: []string{"replay"}, wantCode: exitUsage, wantStdout: "", wantStderr: "usage:"},
		{name: "replay two dirs", args: []string{"replay", "a", "b"}, wantCode: exitUsage, wantStdout: "", wantStderr: "usage:"},
		{name: "doctor extra arg", args: []string{"doctor", "x"}, wantCode: exitUsage, wantStdout: "", wantStderr: "usage:"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var stdout, stderr bytes.Buffer

			if got := run(tc.args, &stdout, &stderr); got != tc.wantCode {
				t.Errorf("exit code = %d, want %d", got, tc.wantCode)
			}

			if !strings.HasPrefix(stdout.String(), tc.wantStdout) {
				t.Errorf("stdout = %q, want prefix %q", stdout.String(), tc.wantStdout)
			}

			if !strings.HasPrefix(stderr.String(), tc.wantStderr) {
				t.Errorf("stderr = %q, want prefix %q", stderr.String(), tc.wantStderr)
			}
		})
	}
}
