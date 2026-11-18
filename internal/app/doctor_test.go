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
		name  string
		tools scanners.Tools
		want  []string
	}{
		{
			name:  "installed",
			tools: fakeTools(t, "version-ok", "version-ok"),
			want:  []string{"ok zizmor: 1.2.3\n", "ok actionlint: 1.2.3\n"},
		},
		{
			name:  "missing is a warning",
			tools: fakeTools(t, "absent", "version-bad"),
			want:  []string{"warn zizmor: not installed\n", "warn actionlint: version could not be read\n"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var out bytes.Buffer
			if err := doctor(t.Context(), dir, tc.tools, &out); err != nil {
				t.Fatalf("doctor: %v", err)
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
