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
