//go:build linux || darwin

package app

import (
	"bytes"
	"strings"
	"testing"

	"github.com/MarselOtska/cerberus/internal/scanners"
)

func TestDoctorReportsScanners(t *testing.T) {
	t.Parallel()

	dir := workflowRepo(t)

	tests := []struct {
		name    string
		tools   scanners.Tools
		want    []string
		wantErr bool
	}{
		{
			name:  "pinned versions",
			tools: fakeTools(t, "version-zizmor", "version-actionlint"),
			want:  []string{"ok zizmor: 1.29.0\n", "ok actionlint: 1.7.12\n"},
		},
		{
			name:    "another version fails",
			tools:   fakeTools(t, "version-ok", "version-actionlint"),
			want:    []string{"fail zizmor: 1.2.3, want 1.29.0\n", "ok actionlint: 1.7.12\n"},
			wantErr: true,
		},
		{
			name:  "missing is a warning",
			tools: fakeTools(t, "absent", "version-actionlint"),
			want:  []string{"warn zizmor: not installed\n", "ok actionlint: 1.7.12\n"},
		},
		{
			name:    "an unreadable version fails, as it stops a scan",
			tools:   fakeTools(t, "version-zizmor", "version-bad"),
			want:    []string{"ok zizmor: 1.29.0\n", "fail actionlint: version could not be read\n"},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var out bytes.Buffer
			if err := doctor(t.Context(), dir, tc.tools, &out); (err != nil) != tc.wantErr {
				t.Fatalf("doctor() error = %v, want error %v", err, tc.wantErr)
			}

			for _, line := range tc.want {
				if !strings.Contains(out.String(), line) {
					t.Errorf("output lacks %q:\n%s", line, out.String())
				}
			}

			if !strings.Contains(out.String(), "sandbox: ") {
				t.Errorf("output has no sandbox line:\n%s", out.String())
			}
		})
	}
}
