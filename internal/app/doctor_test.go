//go:build linux || darwin

package app

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
		{
			name:  "gitleaks and osv-scanner at the pins",
			tools: fakeTools(t, "version-zizmor", "version-actionlint"),
			want:  []string{"ok gitleaks: 8.30.1\n", "ok osv-scanner: 2.7.1\n"},
		},
		{
			name:    "gitleaks at another version fails",
			tools:   withTool(fakeTools(t, "version-zizmor", "version-actionlint"), "gitleaks-old", ""),
			want:    []string{"fail gitleaks: 8.18.0, want 8.30.1\n"},
			wantErr: true,
		},
		{
			name:    "osv-scanner at another version fails",
			tools:   withTool(fakeTools(t, "version-zizmor", "version-actionlint"), "", "osv-old"),
			want:    []string{"fail osv-scanner: 1.9.0, want 2.7.1\n"},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var out bytes.Buffer
			if err := doctor(t.Context(), dir, tc.tools, time.Now(), &out); (err != nil) != tc.wantErr {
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

// withTool swaps in another fake gitleaks or osv-scanner; an empty name keeps
// the one there.
func withTool(tools scanners.Tools, gitleaks, osv string) scanners.Tools {
	if gitleaks != "" {
		tools.Gitleaks = filepath.Join(filepath.Dir(tools.Gitleaks), gitleaks)
	}

	if osv != "" {
		tools.OSVScanner = filepath.Join(filepath.Dir(tools.OSVScanner), osv)
	}

	return tools
}

// The database is the one input doctor reads without running anything. A
// stale or partial one only weakens the dependency check, so it warns; one a
// scan would stop on fails.
func TestDoctorReportsDatabase(t *testing.T) {
	t.Parallel()

	dir := workflowRepo(t)
	now := time.Now()
	aged := func(days int) func(t *testing.T) string { return agedDB(now, days) }

	tests := []struct {
		name    string
		db      func(t *testing.T) string
		want    []string
		wantErr bool
	}{
		{
			name: "fresh",
			db:   aged(1),
			want: []string{"ok osv-db: ", ", updated 1 days ago\n"},
		},
		{
			name: "older than a week",
			db:   aged(9),
			want: []string{"warn osv-db: ", ", updated 9 days ago, older than 7 days\n"},
		},
		{
			name: "not configured",
			db:   func(*testing.T) string { return "" },
			want: []string{"warn osv-db: not configured, dependencies are not checked (--osv-db)\n"},
		},
		{
			name:    "missing",
			db:      absentDB,
			want:    []string{"fail osv-db: directory does not exist\n"},
			wantErr: true,
		},
		{
			name: "an ecosystem missing",
			db:   npmlessDB,
			want: []string{"warn osv-db: no data for npm\n", "ok osv-db: "},
		},
		{
			name:    "not a directory",
			db:      fileDB,
			want:    []string{"fail osv-db: is not a readable directory\n"},
			wantErr: true,
		},
		{
			name:    "inside the repository",
			db:      dbInside(dir),
			want:    []string{"fail osv-db: is inside, or holds, the repository under review or the temporary directory\n"},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tools := fakeTools(t, "version-zizmor", "version-actionlint")
			tools.OSVDB = tc.db(t)

			var out bytes.Buffer
			if err := doctor(t.Context(), dir, tools, now, &out); (err != nil) != tc.wantErr {
				t.Fatalf("doctor() error = %v, want error %v\n%s", err, tc.wantErr, out.String())
			}

			for _, line := range tc.want {
				if !strings.Contains(out.String(), line) {
					t.Errorf("output lacks %q:\n%s", line, out.String())
				}
			}
		})
	}
}

// agedDB is a database whose files were last updated the given days before now.
func agedDB(now time.Time, days int) func(t *testing.T) string {
	return func(t *testing.T) string {
		t.Helper()

		db := osvTestDB(t)
		when := now.Add(-time.Duration(days) * 24 * time.Hour)

		for _, eco := range []string{"Go", "PyPI", "crates.io", "npm"} {
			if err := os.Chtimes(filepath.Join(db, "osv-scalibr", eco, "all.zip"), when, when); err != nil {
				t.Fatal(err)
			}
		}

		return db
	}
}

// absentDB is a database directory that does not exist.
func absentDB(t *testing.T) string {
	t.Helper()

	return filepath.Join(t.TempDir(), "absent")
}

// npmlessDB is a database without the npm data.
func npmlessDB(t *testing.T) string {
	t.Helper()

	db := osvTestDB(t)
	if err := os.Remove(filepath.Join(db, "osv-scalibr", "npm", "all.zip")); err != nil {
		t.Fatal(err)
	}

	return db
}

// fileDB is a database path that names a file.
func fileDB(t *testing.T) string {
	t.Helper()

	f := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(f, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	return f
}

// dbInside is a database directory inside the repository at dir.
func dbInside(dir string) func(t *testing.T) string {
	return func(t *testing.T) string {
		t.Helper()

		db := filepath.Join(dir, "osvdb-"+strings.ReplaceAll(t.Name(), "/", "-"))
		if err := os.MkdirAll(db, 0o750); err != nil {
			t.Fatal(err)
		}

		return db
	}
}
