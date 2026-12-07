//go:build linux || darwin

package scanners

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/MarselOtska/cerberus/internal/review"
)

// osvDB builds a database directory with an all.zip for each ecosystem. The
// fake osv-scanner never opens the zips; the real one reads entries.
func osvDB(t *testing.T, entries map[string]string, ecosystems ...string) string {
	t.Helper()

	db := t.TempDir()

	for _, eco := range ecosystems {
		dir := filepath.Join(db, "osv-scalibr", eco)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}

		writeZip(t, filepath.Join(dir, "all.zip"), entries)
	}

	return db
}

// writeZip writes a zip archive of the entries, named by their keys.
func writeZip(t *testing.T, path string, entries map[string]string) {
	t.Helper()

	var b bytes.Buffer

	w := zip.NewWriter(&b)

	for name, body := range entries {
		e, err := w.Create(name)
		if err != nil {
			t.Fatal(err)
		}

		if _, err := e.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}

	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(path, b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

func depTools(t *testing.T, osvBin, db string) Tools {
	t.Helper()

	return Tools{
		Zizmor: bin(t, "clean"), Actionlint: bin(t, "clean"), Gitleaks: bin(t, "gitleaks-clean"),
		OSVScanner: bin(t, osvBin), OSVDB: db, Timeout: 30 * time.Second,
	}
}

func TestRunOSVFindings(t *testing.T) {
	t.Parallel()

	db := osvDB(t, nil, "npm", "Go")
	in := Input{
		Changed: changed("web/package-lock.json", "go.mod", "README.md"),
		Renames: nil, Texts: nil,
		Base: mapTree{},
		Head: mapTree{
			"web/package-lock.json": "# vuln MAL-2026-1 evil-pkg@1.0.0\n",
			"go.mod":                "# vuln GHSA-aaaa-bbbb-cccc example.com/m@1.2.3\n",
			"README.md":             "# vuln MAL-2026-2 not-a-lockfile@1.0.0\n",
		},
	}

	got, err := Run(context.Background(), depTools(t, "osv-scanner", db), in)
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}

	want := []leakRow{
		{"osv/GHSA-aaaa-bbbb-cccc", review.SeverityMedium, "go.mod", 0, "example.com/m@1.2.3"},
		{"osv/MAL-2026-1", review.SeverityHigh, "web/package-lock.json", 0, "evil-pkg@1.0.0"},
	}
	if diff := cmp.Diff(want, leakRows(got.Findings)); diff != "" {
		t.Errorf("findings (-want +got):\n%s", diff)
	}

	for _, f := range got.Findings {
		if f.Message != Message(f.RuleID) || f.Message == "" {
			t.Errorf("message of %s = %q, want the fixed message", f.RuleID, f.Message)
		}
	}

	if len(got.Notes) != 0 {
		t.Errorf("Notes = %q, want none", got.Notes)
	}
}

func TestRunOSVDifferential(t *testing.T) {
	t.Parallel()

	const (
		evil  = "# vuln MAL-2026-1 evil-pkg@1.0.0\n"
		other = "# vuln GHSA-aaaa-bbbb-cccc left-pad@1.3.0\n"
	)

	tests := []struct {
		name    string
		changed []string
		renames []Rename
		base    mapTree
		head    mapTree
		want    []leakRow
	}{
		{
			name:    "a dependency already vulnerable in base is not new",
			changed: []string{"package-lock.json"},
			base:    mapTree{"package-lock.json": evil},
			head:    mapTree{"package-lock.json": "# changed\n" + evil},
			want:    []leakRow{},
		},
		{
			name:    "a new vulnerable dependency next to an old one is new",
			changed: []string{"package-lock.json"},
			base:    mapTree{"package-lock.json": evil},
			head:    mapTree{"package-lock.json": evil + other},
			want:    []leakRow{{"osv/GHSA-aaaa-bbbb-cccc", review.SeverityMedium, "package-lock.json", 0, "left-pad@1.3.0"}},
		},
		{
			name:    "a lockfile moved with its dependencies is not new",
			changed: []string{"app/package-lock.json"},
			renames: []Rename{{Old: review.NewUntrusted("package-lock.json"), New: review.NewUntrusted("app/package-lock.json")}},
			base:    mapTree{"package-lock.json": evil},
			head:    mapTree{"app/package-lock.json": evil},
			want:    []leakRow{},
		},
		{
			name:    "the same dependency in a new lockfile is new",
			changed: []string{"app/package-lock.json"},
			base:    mapTree{"package-lock.json": evil},
			head:    mapTree{"app/package-lock.json": evil, "package-lock.json": evil},
			want:    []leakRow{{"osv/MAL-2026-1", review.SeverityHigh, "app/package-lock.json", 0, "evil-pkg@1.0.0"}},
		},
		{
			name:    "a base of another kind is no base",
			changed: []string{"yarn.lock"},
			renames: []Rename{{Old: review.NewUntrusted("go.mod"), New: review.NewUntrusted("yarn.lock")}},
			base:    mapTree{"go.mod": evil},
			head:    mapTree{"yarn.lock": evil},
			want:    []leakRow{{"osv/MAL-2026-1", review.SeverityHigh, "yarn.lock", 0, "evil-pkg@1.0.0"}},
		},
	}

	db := osvDB(t, nil, "npm", "Go")

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			in := Input{Changed: changed(tc.changed...), Renames: tc.renames, Texts: nil, Base: tc.base, Head: tc.head}

			got, err := Run(context.Background(), depTools(t, "osv-scanner", db), in)
			if err != nil {
				t.Fatalf("Run() error = %v", err)
			}

			if diff := cmp.Diff(tc.want, leakRows(got.Findings)); diff != "" {
				t.Errorf("findings (-want +got):\n%s", diff)
			}
		})
	}
}

// Without a database the dependency check is skipped, visibly, and needs no
// osv-scanner.
func TestRunOSVNotes(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		db   string
		head mapTree
		want []string
	}{
		{
			name: "no database configured",
			db:   "",
			head: mapTree{"package-lock.json": "# vuln MAL-2026-1 evil-pkg@1.0.0\n"},
			want: []string{noteNoDB},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			in := Input{Changed: changed("package-lock.json"), Renames: nil, Texts: nil, Base: mapTree{}, Head: tc.head}
			tools := depTools(t, "osv-scanner", tc.db)
			tools.OSVScanner = filepath.Join(t.TempDir(), "absent")

			got, err := Run(context.Background(), tools, in)
			if err != nil {
				t.Fatalf("Run() error = %v", err)
			}

			if diff := cmp.Diff(tc.want, got.Notes); diff != "" {
				t.Errorf("notes (-want +got):\n%s", diff)
			}

			if i := slices.IndexFunc(got.Notes, func(n string) bool { return !ValidNote(n) }); i >= 0 {
				t.Errorf("ValidNote(%q) = false", got.Notes[i])
			}

			if len(got.Findings) != 0 {
				t.Errorf("Findings = %v, want none", got.Findings)
			}
		})
	}
}

// A database the operator configured must be there in full: a failed download
// or a cache miss must not turn the check off. A database that holds the
// repository or the temporary directory would give osv-scanner read access to
// them, so it is refused like one inside the repository.
func TestRunOSVDatabaseUnusable(t *testing.T) {
	t.Parallel()

	repo := t.TempDir()
	parent := filepath.Dir(repo)

	tmp, err := filepath.EvalSymlinks(os.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name    string
		db      string
		repoDir string
		want    error
	}{
		{name: "the directory missing", db: filepath.Join(t.TempDir(), "absent"), repoDir: "", want: ErrDatabaseMissing},
		{name: "not a directory", db: filepath.Join(osvDB(t, nil, "npm"), "osv-scalibr", "npm", "all.zip"), repoDir: "", want: ErrDatabaseMissing},
		{name: "one ecosystem missing", db: osvDB(t, nil, "Go"), repoDir: "", want: ErrDatabaseMissing},
		{name: "inside the repository", db: osvDB(t, nil, "Go", "npm"), repoDir: parent, want: ErrDatabaseInRepo},
		{name: "holding the repository", db: parent, repoDir: repo, want: ErrDatabaseInRepo},
		{name: "holding the temporary directory", db: filepath.Dir(tmp), repoDir: "", want: ErrDatabaseInRepo},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			in := Input{
				Changed: changed("go.mod", "package-lock.json"), Renames: nil, Texts: nil, Base: mapTree{},
				Head: mapTree{"go.mod": "# vuln GO-2026-1 m@1.0.0\n", "package-lock.json": "# vuln MAL-2026-1 evil-pkg@1.0.0\n"},
			}

			tools := depTools(t, "osv-scanner", tc.db)
			tools.RepoDir = tc.repoDir

			got, err := Run(context.Background(), tools, in)
			if !errors.Is(err, tc.want) {
				t.Fatalf("Run() error = %v, want %v", err, tc.want)
			}

			// The operator reads this text: a database refused for where it
			// lies must not read as a scanner binary refused (review round 2).
			if errors.Is(err, ErrDatabaseInRepo) && strings.Contains(err.Error(), "binary") {
				t.Errorf("Run() error = %q names a binary, want the database", err)
			}

			if len(got.Findings) != 0 || len(got.Notes) != 0 {
				t.Errorf("Run() = %v, want nothing", got)
			}
		})
	}
}

func TestRunOSVFailsClosed(t *testing.T) {
	t.Parallel()

	db := osvDB(t, nil, "npm")
	inRepo := t.TempDir()

	if err := os.MkdirAll(filepath.Join(inRepo, "db", "osv-scalibr", "npm"), 0o700); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name  string
		bin   string
		db    string
		repo  string
		want  error
		head  string
		exact bool
	}{
		{name: "unreadable output", bin: "osv-garbage", db: db, want: ErrMalformedOutput},
		{name: "an exit code that reports nothing", bin: "osv-crash", db: db, want: ErrScannerFailed},
		{name: "an exit code the report contradicts", bin: "osv-lie", db: db, want: ErrMalformedOutput},
		{name: "another version", bin: "osv-old", db: db, want: ErrVersionMismatch},
		{name: "not installed", bin: "absent", db: db, want: ErrScannerMissing},
		{name: "a database inside the repository", bin: "osv-scanner", db: filepath.Join(inRepo, "db"), repo: inRepo, want: ErrDatabaseInRepo},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			in := Input{Changed: changed("package-lock.json"), Renames: nil, Texts: nil, Base: mapTree{}, Head: mapTree{"package-lock.json": "{}\n"}}
			tools := depTools(t, tc.bin, tc.db)
			tools.RepoDir = tc.repo

			got, err := Run(context.Background(), tools, in)
			if !errors.Is(err, tc.want) {
				t.Fatalf("Run() = %v, %v; want %v", got, err, tc.want)
			}
		})
	}
}

func TestOSVArgs(t *testing.T) {
	t.Parallel()

	targets := []depTarget{
		{name: "0/package-lock.json", depFile: depFile{path: "a/package-lock.json", kind: lockfileKind{parseAs: "package-lock.json", ecosystem: "npm"}, content: ""}},
		{name: "1/requirements.txt", depFile: depFile{path: "requirements-dev.txt", kind: lockfileKind{parseAs: "requirements.txt", ecosystem: "PyPI"}, content: ""}},
	}

	want := []string{
		"scan", "source",
		"--offline",
		"--local-db-path=/db",
		"--config=cerberus/osv-scanner.toml",
		"--format=json",
		"--all-vulns",
		"--no-call-analysis=all",
		"--allow-no-lockfiles",
		"-L", "package-lock.json:./0/package-lock.json",
		"-L", "requirements.txt:./1/requirements.txt",
	}
	if diff := cmp.Diff(want, osvArgs("/db", targets)); diff != "" {
		t.Errorf("args (-want +got):\n%s", diff)
	}
}

func TestLockfileOf(t *testing.T) {
	t.Parallel()

	tests := []struct {
		path string
		want string
	}{
		{"package-lock.json", "npm"},
		{"web/yarn.lock", "npm"},
		{"pnpm-lock.yaml", "npm"},
		{"bun.lock", "npm"},
		{"requirements.txt", "PyPI"},
		{"requirements-dev.txt", "PyPI"},
		{"poetry.lock", "PyPI"},
		{"uv.lock", "PyPI"},
		{"Pipfile.lock", "PyPI"},
		{"go.mod", "Go"},
		{"Cargo.lock", "crates.io"},
		{"npm-shrinkwrap.json", "npm"},
		{"pdm.lock", "PyPI"},
		{"pylock.toml", "PyPI"},
		{"py/pylock.dev.toml", "PyPI"},
		{"package.json", ""},
		{"pyproject.toml", ""},
		{"pylock.txt", ""},
		{"go.sum", ""},
		{"requirements.in", ""},
		{"README.md", ""},
	}

	for _, tc := range tests {
		kind, ok := lockfileOf(tc.path)
		if got := kind.ecosystem; got != tc.want || ok != (tc.want != "") {
			t.Errorf("lockfileOf(%q) = %q, %v; want %q", tc.path, got, ok, tc.want)
		}
	}
}

func TestParseOSVRejects(t *testing.T) {
	t.Parallel()

	const dir = "/scan"

	files := map[string]depFile{"0/package-lock.json": {path: "package-lock.json", kind: lockfileKind{parseAs: "package-lock.json", ecosystem: "npm"}, content: ""}}
	result := func(path, typ, eco, id string) string {
		return `{"results":[{"source":{"path":"` + path + `","type":"` + typ + `"},"packages":[{"package":{"name":"p","version":"1","ecosystem":"` +
			eco + `"},"vulnerabilities":[{"id":"` + id + `"}]}]}]}`
	}

	if hits, err := parseOSV([]byte(result("/scan/0/package-lock.json", "lockfile", "npm", "MAL-1")), dir, files); err != nil || len(hits) != 1 {
		t.Fatalf("parseOSV() = %v, %v; want one hit", hits, err)
	}

	tests := []struct {
		name string
		in   string
	}{
		{name: "empty", in: ""},
		{name: "null", in: "null"},
		{name: "no results", in: `{}`},
		{name: "null results", in: `{"results":null}`},
		{name: "trailing data", in: `{"results":[]}{}`},
		{name: "a file not scanned", in: result("/scan/1/package-lock.json", "lockfile", "npm", "MAL-1")},
		{name: "a path outside the scan", in: result("/other/0/package-lock.json", "lockfile", "npm", "MAL-1")},
		{name: "another source type", in: result("/scan/0/package-lock.json", "sbom", "npm", "MAL-1")},
		{name: "another ecosystem", in: result("/scan/0/package-lock.json", "lockfile", "PyPI", "MAL-1")},
		{name: "an ID outside the charset", in: result("/scan/0/package-lock.json", "lockfile", "npm", `MAL\u001b[2J`)},
		{name: "an empty ID", in: result("/scan/0/package-lock.json", "lockfile", "npm", "")},
		{name: "a package with no name", in: `{"results":[{"source":{"path":"/scan/0/package-lock.json","type":"lockfile"},"packages":[{"package":{"name":"","version":"1","ecosystem":"npm"},"vulnerabilities":[{"id":"X"}]}]}]}`},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if hits, err := parseOSV([]byte(tc.in), dir, files); !errors.Is(err, ErrMalformedOutput) {
				t.Fatalf("parseOSV() = %v, %v; want ErrMalformedOutput", hits, err)
			}
		})
	}
}

func FuzzParseOSV(f *testing.F) {
	f.Add([]byte(`{"results":[]}`))
	f.Add([]byte(`{"results":[{"source":{"path":"/scan/0/go.mod","type":"lockfile"},"packages":[{"package":{"name":"m","version":"1","ecosystem":"Go"},"vulnerabilities":[{"id":"GO-1"}]}]}]}`))

	files := map[string]depFile{"0/go.mod": {path: "go.mod", kind: lockfileKind{parseAs: "go.mod", ecosystem: "Go"}, content: ""}}

	f.Fuzz(func(t *testing.T, data []byte) {
		hits, err := parseOSV(data, "/scan", files)
		if err != nil {
			if !errors.Is(err, ErrMalformedOutput) {
				t.Fatalf("unexpected error: %v", err)
			}

			return
		}

		for _, h := range hits {
			if h.path != "go.mod" || !validOSVID(h.id) || h.ecosystem != "Go" {
				t.Fatalf("parsed an invalid hit: %+v", h)
			}
		}
	})
}

func TestInspectDatabase(t *testing.T) {
	t.Parallel()

	db := osvDB(t, nil, "Go", "npm")
	old := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

	if err := os.Chtimes(osvZip(db, "npm"), old, old); err != nil {
		t.Fatal(err)
	}

	resolved, err := filepath.EvalSymlinks(db)
	if err != nil {
		t.Fatal(err)
	}

	got := inspectDatabase(Tools{OSVDB: db})
	want := Database{Dir: resolved, Problem: "", Updated: old, Ecosystems: []string{"Go", "npm"}, Missing: []string{"PyPI", "crates.io"}}

	if diff := cmp.Diff(want, got, cmp.Comparer(func(a, b time.Time) bool { return a.Equal(b) })); diff != "" {
		t.Errorf("inspectDatabase() (-want +got):\n%s", diff)
	}

	// A file where the directory should be stops a scan, as a missing one does not.
	notDir := filepath.Join(t.TempDir(), "db")
	if err := os.WriteFile(notDir, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	problems := []struct {
		name     string
		tools    Tools
		want     string
		unusable bool
	}{
		{name: "usable", tools: Tools{OSVDB: db}, want: "", unusable: false},
		{name: "not configured", tools: Tools{}, want: problemNoDB, unusable: false},
		{name: "missing", tools: Tools{OSVDB: filepath.Join(db, "absent")}, want: problemDBMissing, unusable: true},
		{name: "not a directory", tools: Tools{OSVDB: notDir}, want: problemDBUnusable, unusable: true},
		{name: "inside the repository", tools: Tools{OSVDB: db, RepoDir: filepath.Dir(db)}, want: problemDBInRepo, unusable: true},
	}

	for _, tc := range problems {
		got := inspectDatabase(tc.tools)
		if got.Problem != tc.want || got.Unusable() != tc.unusable {
			t.Errorf("%s: Problem = %q, Unusable() = %v, want %q, %v", tc.name, got.Problem, got.Unusable(), tc.want, tc.unusable)
		}
	}
}

// The lockfiles osv-scanner 2.7.1 knows under another name are written under
// the name its -L flag reads them by.
func TestLockfileParseAs(t *testing.T) {
	t.Parallel()

	for p, want := range map[string]string{
		"npm-shrinkwrap.json": "package-lock.json",
		"pdm.lock":            "pdm.lock",
		"pylock.toml":         "pylock.toml",
		"pylock.dev.toml":     "pylock.toml",
		"REQUIREMENTS.txt":    "requirements.txt",
	} {
		if kind, _ := lockfileOf(p); kind.parseAs != want {
			t.Errorf("lockfileOf(%q).parseAs = %q, want %q", p, kind.parseAs, want)
		}
	}
}

// The new lockfile names reach osv-scanner, so a malicious package in a
// shrinkwrap or a PEP 751 lockfile is found.
func TestRunOSVReadsEveryLockfileName(t *testing.T) {
	t.Parallel()

	in := Input{
		Changed: changed("npm-shrinkwrap.json", "py/pylock.dev.toml", "pdm.lock"),
		Renames: nil, Texts: nil, Base: mapTree{},
		Head: mapTree{
			"npm-shrinkwrap.json": "# vuln MAL-2026-1 evil-pkg@1.0.0\n",
			"py/pylock.dev.toml":  "# vuln MAL-2026-2 evil-py@1.0.0\n",
			"pdm.lock":            "# vuln MAL-2026-3 evil-pdm@1.0.0\n",
		},
	}

	got, err := Run(context.Background(), depTools(t, "osv-scanner", osvDB(t, nil, "npm", "PyPI")), in)
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}

	want := []leakRow{
		{"osv/MAL-2026-1", review.SeverityHigh, "npm-shrinkwrap.json", 0, "evil-pkg@1.0.0"},
		{"osv/MAL-2026-3", review.SeverityHigh, "pdm.lock", 0, "evil-pdm@1.0.0"},
		{"osv/MAL-2026-2", review.SeverityHigh, "py/pylock.dev.toml", 0, "evil-py@1.0.0"},
	}
	if diff := cmp.Diff(want, leakRows(got.Findings)); diff != "" {
		t.Errorf("findings (-want +got):\n%s", diff)
	}
}

// A changed dependency file the scan cannot check is reported on that file, so
// the gap is visible: a manifest without a changed lockfile next to it or
// above it, and a dependency file of an ecosystem Cerberus does not check. No
// database is needed to say so.
func TestRunReportsUncheckedDependencyFiles(t *testing.T) {
	t.Parallel()

	files := map[string]bool{
		"alone/package.json":       true,
		"locked/package.json":      false,
		"locked/package-lock.json": false,
		"ws/uv.lock":               false,
		"ws/sub/pyproject.toml":    false,
		"other/pyproject.toml":     true,
		"Cargo.toml":               true,
		"pom.xml":                  true,
		"ruby/Gemfile.lock":        true,
		"bun/bun.lockb":            true,
		"deno/deno.lock":           true,
		"app/App.csproj":           true,
		"README.md":                false,
	}

	head := mapTree{}
	paths := make([]string, 0, len(files))

	for p := range files {
		head[p] = "{}\n"
		paths = append(paths, p)
	}

	in := Input{Changed: changed(paths...), Renames: nil, Texts: nil, Base: mapTree{}, Head: head}
	tools := depTools(t, "osv-scanner", "")
	tools.OSVScanner = filepath.Join(t.TempDir(), "absent")

	got, err := Run(context.Background(), tools, in)
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}

	want := []leakRow{
		{ruleNoLockfile, review.SeverityLow, "Cargo.toml", 0, ""},
		{ruleNoLockfile, review.SeverityLow, "alone/package.json", 0, ""},
		{ruleUnsupported, review.SeverityLow, "app/App.csproj", 0, ""},
		{ruleUnsupported, review.SeverityLow, "bun/bun.lockb", 0, ""},
		{ruleUnsupported, review.SeverityLow, "deno/deno.lock", 0, ""},
		{ruleNoLockfile, review.SeverityLow, "other/pyproject.toml", 0, ""},
		{ruleUnsupported, review.SeverityLow, "pom.xml", 0, ""},
		{ruleUnsupported, review.SeverityLow, "ruby/Gemfile.lock", 0, ""},
	}
	if diff := cmp.Diff(want, leakRows(got.Findings)); diff != "" {
		t.Errorf("findings (-want +got):\n%s", diff)
	}

	if diff := cmp.Diff([]string{noteNoDB}, got.Notes); diff != "" {
		t.Errorf("notes (-want +got):\n%s", diff)
	}

	for _, f := range got.Findings {
		if f.Message != Message(f.RuleID) || f.Message == "" || !ValidFinding(f.RuleID, f.Path.Raw(), f.Line, f.Severity) {
			t.Errorf("%s on %s: message %q, or ValidFinding false", f.RuleID, f.Path.Raw(), f.Message)
		}
	}
}

func TestValidUncheckedFinding(t *testing.T) {
	t.Parallel()

	tests := []struct {
		rule, file string
		line       int
		severity   review.Severity
		want       bool
	}{
		{ruleNoLockfile, "web/package.json", 0, review.SeverityLow, true},
		{ruleUnsupported, "pom.xml", 0, review.SeverityLow, true},
		{ruleNoLockfile, "pom.xml", 0, review.SeverityLow, false},
		{ruleUnsupported, "package.json", 0, review.SeverityLow, false},
		{ruleNoLockfile, "package.json", 1, review.SeverityLow, false},
		{ruleNoLockfile, "package.json", 0, review.SeverityHigh, false},
		{ruleNoLockfile, "../package.json", 0, review.SeverityLow, false},
		{"deps/other", "package.json", 0, review.SeverityLow, false},
	}

	for _, tc := range tests {
		if got := ValidFinding(tc.rule, tc.file, tc.line, tc.severity); got != tc.want {
			t.Errorf("ValidFinding(%q, %q, %d, %v) = %v, want %v", tc.rule, tc.file, tc.line, tc.severity, got, tc.want)
		}
	}
}

func TestValidOSVFinding(t *testing.T) {
	t.Parallel()

	tests := []struct {
		rule, file string
		line       int
		severity   review.Severity
		want       bool
	}{
		{"osv/MAL-2026-1", "package-lock.json", 0, review.SeverityHigh, true},
		{"osv/GHSA-aaaa-bbbb-cccc", "web/yarn.lock", 0, review.SeverityMedium, true},
		{"osv/MAL-2026-1", "package-lock.json", 0, review.SeverityMedium, false},
		{"osv/GHSA-aaaa-bbbb-cccc", "go.mod", 0, review.SeverityHigh, false},
		{"osv/GO-2026-1", "go.mod", 3, review.SeverityMedium, false},
		{"osv/GO-2026-1", "README.md", 0, review.SeverityMedium, false},
		{"osv/GO-2026-1", "../go.mod", 0, review.SeverityMedium, false},
		{"osv/GO 2026", "go.mod", 0, review.SeverityMedium, false},
		{"osv/", "go.mod", 0, review.SeverityMedium, false},
	}

	for _, tc := range tests {
		if got := ValidFinding(tc.rule, tc.file, tc.line, tc.severity); got != tc.want {
			t.Errorf("ValidFinding(%q, %q, %d, %v) = %v, want %v", tc.rule, tc.file, tc.line, tc.severity, got, tc.want)
		}
	}

	if got, want := Message("osv/MAL-2026-1"), "osv-scanner: a dependency the change adds has advisory MAL-2026-1, see https://osv.dev/vulnerability/MAL-2026-1"; got != want {
		t.Errorf("Message() = %q, want %q", got, want)
	}

	ecosystem := "npm dependencies were not checked for known vulnerabilities: the OSV database has no npm data"
	for _, n := range []string{"", "note", ecosystem} {
		if ValidNote(n) {
			t.Errorf("ValidNote(%q) = true", n)
		}
	}
}

// The real osv-scanner, offline, against a database built here.
func TestRealOSVScanner(t *testing.T) {
	t.Parallel()

	if _, err := exec.LookPath(nameOSVScanner); err != nil {
		t.Skip("osv-scanner is not installed")
	}

	db := osvDB(t, map[string]string{
		"MAL-2026-1.json": `{"schema_version":"1.6.0","id":"MAL-2026-1","modified":"2026-01-01T00:00:00Z","summary":"x",` +
			`"affected":[{"package":{"ecosystem":"npm","name":"evil-pkg"},"versions":["1.0.0"]}]}`,
	}, "npm")

	lock := func(deps ...string) string {
		s := `{"name":"x","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{"":{"name":"x","version":"1.0.0"}`
		for _, d := range deps {
			s += `,"node_modules/` + d + `":{"version":"` + map[string]string{"evil-pkg": "1.0.0", "left-pad": "1.3.0"}[d] + `"}`
		}

		return s + "}}\n"
	}

	in := Input{
		Changed: changed("package-lock.json", "app/package-lock.json"), Renames: nil, Texts: nil,
		Base: mapTree{"package-lock.json": lock("evil-pkg")},
		Head: mapTree{"package-lock.json": lock("evil-pkg", "left-pad"), "app/package-lock.json": lock("evil-pkg")},
	}

	tools := Tools{Zizmor: "", Actionlint: "", Gitleaks: bin(t, "gitleaks-clean"), OSVDB: db, Timeout: time.Minute}

	got, err := Run(context.Background(), tools, in)
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}

	want := []leakRow{{"osv/MAL-2026-1", review.SeverityHigh, "app/package-lock.json", 0, "evil-pkg@1.0.0"}}
	if diff := cmp.Diff(want, leakRows(got.Findings)); diff != "" {
		t.Errorf("findings (-want +got):\n%s", diff)
	}

	// A lockfile osv-scanner cannot read is a failed scan, not a clean one.
	broken := Input{Changed: changed("package-lock.json"), Renames: nil, Texts: nil, Base: mapTree{}, Head: mapTree{"package-lock.json": "not json\n"}}
	if got, err := Run(context.Background(), tools, broken); !errors.Is(err, ErrScannerFailed) {
		t.Errorf("Run(unreadable lockfile) = %v, %v; want ErrScannerFailed", got, err)
	}
}

// A report naming a package the lockfile does not hold is malformed: the
// scanner cannot invent a finding, and Cerberus does not guess which hits to
// keep.
func TestRunOSVRejectsUnlistedPackages(t *testing.T) {
	t.Parallel()

	db := osvDB(t, nil, "npm")

	tests := []struct {
		name, lockfile string
		want           error
	}{
		{"a package the lockfile does not name", `{"packages":{"node_modules/left-pad":{"version":"1.3.0"}}}`, ErrMalformedOutput},
		{"the same report for a lockfile that names it", `{"packages":{"node_modules/invented-pkg":{"version":"6.6.6"}}}`, nil},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			in := Input{
				Changed: changed("package-lock.json"), Renames: nil, Texts: nil,
				Base: mapTree{},
				Head: mapTree{"package-lock.json": tc.lockfile + "\n"},
			}

			got, err := Run(context.Background(), depTools(t, "osv-invent", db), in)
			if !errors.Is(err, tc.want) {
				t.Fatalf("Run() = %v, %v; want %v", leakRows(got.Findings), err, tc.want)
			}

			if tc.want == nil && len(got.Findings) != 1 {
				t.Errorf("Run() = %v, want the one invented finding", leakRows(got.Findings))
			}
		})
	}
}

func TestCheckListed(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		lockfile     string
		content      string
		pkg, version string
		listed       bool
	}{
		{"package-lock.json key", "package-lock.json", `"node_modules/left-pad": {"version": "1.3.0"}`, "left-pad", "1.3.0", true},
		{"nested scoped package", "package-lock.json", `"node_modules/a/node_modules/@s/p": {"version": "2.0.0"}`, "@s/p", "2.0.0", true},
		{"yarn.lock", "yarn.lock", "\"@babel/core@^7.0.0\":\n  version \"7.1.0\"\n", "@babel/core", "7.1.0", true},
		{"pnpm-lock.yaml", "pnpm-lock.yaml", "  /lodash@4.17.21:\n", "lodash", "4.17.21", true},
		{"pnpm-lock.yaml v5 peer suffix", "pnpm-lock.yaml", "  /react-dom/18.0.0_react@18.0.0:\n", "react-dom", "18.0.0", true},
		{"bun.lock", "bun.lock", `"lodash": ["lodash@4.17.21", "", {}]`, "lodash", "4.17.21", true},
		{"go.mod version without v", "go.mod", "require example.com/m v1.2.3\n", "example.com/m", "1.2.3", true},
		{"go.mod incompatible", "go.mod", "require github.com/x/y v2.0.0+incompatible\n", "github.com/x/y", "2.0.0+incompatible", true},
		{"go.mod pseudo-version", "go.mod", "\texample.com/m v0.0.0-20260101000000-abcdef123456\n", "example.com/m", "0.0.0-20260101000000-abcdef123456", true},
		{"Cargo.lock", "Cargo.lock", "[[package]]\nname = \"serde\"\nversion = \"1.0.0\"\n", "serde", "1.0.0", true},
		{"requirements.txt in PEP 503 form", "requirements.txt", "Django_REST.Framework==3.0.0\n", "django-rest-framework", "3.0.0", true},
		{"Pipfile.lock", "Pipfile.lock", `"requests": {"version": "==2.0.0"}`, "requests", "2.0.0", true},
		{"poetry.lock", "poetry.lock", "[[package]]\nname = \"requests\"\nversion = \"2.0.0\"\n", "requests", "2.0.0", true},
		{"uv.lock", "uv.lock", "[[package]]\nname = \"requests\"\nversion = \"2.0.0\"\n", "requests", "2.0.0", true},
		{"pdm.lock", "pdm.lock", "[[package]]\nname = \"requests\"\nversion = \"2.0.0\"\n", "requests", "2.0.0", true},
		{"pylock.toml", "pylock.toml", "[[packages]]\nname = \"requests\"\nversion = \"2.0.0\"\n", "requests", "2.0.0", true},
		{"a PyPI version written with v", "requirements.txt", "baz==v2.0\n", "baz", "2.0", true},
		{"yarn berry", "yarn.lock", "\"evil-pkg@npm:^1.0.0\":\n  version: 1.0.0\n", "evil-pkg", "1.0.0", true},
		{"pnpm-lock.yaml v9 peer suffix", "pnpm-lock.yaml", "  evil-pkg@1.0.4(react@18.0.0):\n", "evil-pkg", "1.0.4", true},
		{"package-lock.json v1 alias", "package-lock.json", `"my-alias": {"version": "npm:evil-pkg@1.0.3"}`, "evil-pkg", "1.0.3", true},
		{"go.mod replace", "go.mod", "replace example.com/x => example.com/y v1.5.0\n", "example.com/y", "1.5.0", true},
		{"a one-byte name", "package-lock.json", `"node_modules/q": {"version": "1.5.1"}`, "q", "1.5.1", true},

		{"a name the lockfile does not hold", "package-lock.json", `"node_modules/left-pad": {"version": "1.3.0"}`, "evil-pkg", "1.3.0", false},
		{"a version the lockfile does not hold", "package-lock.json", `"node_modules/left-pad": {"version": "1.3.0"}`, "left-pad", "1.3.1", false},
		{"a name inside a longer name", "package-lock.json", `"node_modules/my-pad": {"version": "1.3.0"}`, "pad", "1.3.0", false},
		{"a name before a dot", "package-lock.json", `"node_modules/lodash.merge": {"version": "1.3.0"}`, "lodash", "1.3.0", false},
		{"a version inside a longer version", "package-lock.json", `"node_modules/left-pad": {"version": "1.3.0-beta"}`, "left-pad", "1.3.0", false},
		{"a version after another digit", "package-lock.json", `"node_modules/left-pad": {"version": "11.3.0"}`, "left-pad", "1.3.0", false},
		{"a name after a lone v", "package-lock.json", `"node_modules/vue": {"version": "1.0.0"}`, "ue", "1.0.0", false},
		{"a digit name after a lone v", "package-lock.json", `"node_modules/v8flags": {"version": "1.0.0"}`, "8flags", "1.0.0", false},
		{"a one-byte name inside a longer one", "package-lock.json", `"node_modules/qs": {"version": "1.5.1"}`, "q", "1.5.1", false},
		{"npm names keep their case", "package-lock.json", `"node_modules/Left-Pad": {"version": "1.3.0"}`, "left-pad", "1.3.0", false},
		{"a JSON-escaped name", "package-lock.json", `"node_modules/evil\u002dpkg": {"version": "1.0.0"}`, "evil-pkg", "1.0.0", false},
		{"a TOML-escaped name", "Cargo.lock", "[[package]]\nname = \"evil\\u002dcrate\"\nversion = \"1.0.0\"\n", "evil-crate", "1.0.0", false},
		{"a Go version with an underscore after it", "go.mod", "require example.com/m v1.2.3_x\n", "example.com/m", "1.2.3", false},
		{"go.mod version after a word", "go.mod", "require example.com/m xv1.2.3\n", "example.com/m", "1.2.3", false},
		{"an empty lockfile", "go.mod", "", "example.com/m", "1.2.3", false},
	}

	for _, tc := range tests {
		k, ok := lockfileOf(tc.lockfile)
		if !ok {
			t.Fatalf("lockfileOf(%q) is not a lockfile", tc.lockfile)
		}

		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			files := map[string]depFile{"0/" + k.parseAs: {path: tc.lockfile, kind: k, content: tc.content}}
			hits := []depHit{{path: tc.lockfile, ecosystem: k.ecosystem, name: tc.pkg, version: tc.version, id: "MAL-2026-1"}}

			want := error(nil)
			if !tc.listed {
				want = ErrMalformedOutput
			}

			if err := checkListed(hits, files); !errors.Is(err, want) {
				t.Errorf("checkListed(%q@%q in %q) = %v, want %v", tc.pkg, tc.version, tc.content, err, want)
			}
		})
	}
}

// Each hit is checked against its own lockfile: a package one lockfile holds
// does not vouch for a hit reported in another.
func TestCheckListedPerLockfile(t *testing.T) {
	t.Parallel()

	npm := lockfileKind{parseAs: "package-lock.json", ecosystem: "npm"}
	files := map[string]depFile{
		"0/package-lock.json": {path: "a/package-lock.json", kind: npm, content: `"node_modules/left-pad": {"version": "1.3.0"}`},
		"1/package-lock.json": {path: "b/package-lock.json", kind: npm, content: `"node_modules/evil-pkg": {"version": "1.0.0"}`},
	}
	left := depHit{path: "a/package-lock.json", ecosystem: "npm", name: "left-pad", version: "1.3.0", id: "GHSA-aaaa-bbbb-cccc"}
	evil := depHit{path: "b/package-lock.json", ecosystem: "npm", name: "evil-pkg", version: "1.0.0", id: "MAL-2026-1"}
	misplaced := depHit{path: "a/package-lock.json", ecosystem: "npm", name: "evil-pkg", version: "1.0.0", id: "MAL-2026-1"}
	elsewhere := depHit{path: "c/package-lock.json", ecosystem: "npm", name: "left-pad", version: "1.3.0", id: "MAL-2026-1"}

	tests := []struct {
		name string
		hits []depHit
		want error
	}{
		{"every hit listed", []depHit{left, evil, evil}, nil},
		{"no hits", nil, nil},
		{"one hit in the wrong lockfile", []depHit{left, misplaced, evil}, ErrMalformedOutput},
		{"a lockfile that was not scanned", []depHit{elsewhere}, ErrMalformedOutput},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if err := checkListed(tc.hits, files); !errors.Is(err, tc.want) {
				t.Errorf("checkListed() = %v, want %v", err, tc.want)
			}
		})
	}
}

// presentTerms stays linear in the lockfile: a real lockfile with many hits
// fits its budget, and a lockfile crafted to make it try many term lengths at
// many places stops with ErrTooLarge instead of running for minutes.
func TestPresentTermsBudget(t *testing.T) {
	t.Parallel()

	var lock strings.Builder

	var names, versions []string

	// Names start with any of 26 letters and have 60 lengths; every 25th
	// entry is a hit, 800 in all.
	for i := range 20000 {
		name := fmt.Sprintf("%c%s-%d", 'a'+i%26, strings.Repeat("x", i%60), i)
		version := fmt.Sprintf("%d.%d.%d", i%7, i%13, i)
		fmt.Fprintf(&lock, "    \"node_modules/%s\": {\n      \"version\": \"%s\",\n      \"integrity\": \"sha512-abc\"\n    },\n", name, version)

		if i%25 == 0 {
			names = append(names, name)
			versions = append(versions, version)
		}
	}

	names = append(names, "missing-name")

	for _, terms := range [][]string{names, versions} {
		found, err := presentTerms(lock.String(), terms, true, notTermByte)
		if err != nil {
			t.Fatalf("presentTerms(real lockfile) error = %v", err)
		}

		if len(found) < len(terms)-1 {
			t.Errorf("presentTerms(real lockfile) found %d of %d terms", len(found), len(terms))
		}
	}

	var crafted []string
	for n := 1; n <= maxPackageLen; n++ {
		crafted = append(crafted, "1.0.0-"+strings.Repeat("b", n))
	}

	if _, err := presentTerms(strings.Repeat("1. ", 1<<20), crafted, true, notTermByte); !errors.Is(err, ErrTooLarge) {
		t.Errorf("presentTerms(crafted lockfile) error = %v, want ErrTooLarge", err)
	}
}

func TestReportedName(t *testing.T) {
	t.Parallel()

	tests := []struct {
		ecosystem, in, want string
	}{
		{"PyPI", "Django_REST.Framework", "django-rest-framework"},
		{"PyPI", "zope.interface", "zope-interface"},
		{"PyPI", "a__-..b", "a-b"},
		{"PyPI", "Requests==2.0.0", "requests==2-0-0"},
		{"PyPI", "", ""},
		{"npm", "Left_Pad.js", "Left_Pad.js"},
		{"Go", "github.com/X/y", "github.com/X/y"},
		{"crates.io", "serde_json", "serde_json"},
	}

	for _, tc := range tests {
		if got := reportedName(tc.ecosystem, tc.in); got != tc.want {
			t.Errorf("reportedName(%q, %q) = %q, want %q", tc.ecosystem, tc.in, got, tc.want)
		}
	}
}

// osvPrefixes are the ID prefixes of OSV schema 1.9.2
// (validation/schema.json, $defs.prefix), with SUSE-[SRFO]U spelled out.
var osvPrefixes = []string{ //nolint:gochecknoglobals // fixed table
	"ASB-A", "PUB-A", "ALPINE", "ALSA", "ALBA", "ALEA", "AZL", "BELL", "BIT", "BREW", "CGA", "CLEANSTART", "CLSA",
	"CURL", "CVE", "DEBIAN", "DHI", "DRUPAL", "DSA", "DLA", "ELA", "DTSA", "ECHO", "EEF", "FreeBSD", "GHSA", "GO",
	"GSD", "HSEC", "JLSEC", "KUBE", "LBSEC", "LSN", "MAL", "MINI", "MGASA", "OESA", "OSEC", "OSV", "openSUSE-SU",
	"PHSA", "PSF", "PYSEC", "RHBA", "RHEA", "RHLW", "RHSA", "RLSA", "RXSA", "RPI", "RSEC", "ROOT", "RUSTSEC",
	"SUSE-SU", "SUSE-RU", "SUSE-FU", "SUSE-OU", "UBUNTU", "USN", "V8", "VCPKG",
}

func TestValidOSVID(t *testing.T) {
	t.Parallel()

	for _, p := range osvPrefixes {
		if id := p + "-2026-1"; !validOSVID(id) {
			t.Errorf("validOSVID(%q) = false, want true for schema prefix %s", id, p)
		}
	}

	tests := []struct {
		id   string
		want bool
	}{
		// The IDs the Go, PyPI, crates.io and npm data use.
		{"GHSA-jfh8-c2jp-5v3q", true},
		{"GO-2026-1234", true},
		{"PYSEC-2026-12", true},
		{"RUSTSEC-2026-0001", true},
		{"MAL-2026-123456", true},
		{"PSF-2026-1", true},
		{"CVE-2026-12345", true},
		{"UBUNTU-CVE-2026-12345", true},
		{"CURL-CVE-2026-1234", true},
		{strings.Repeat("A", maxIDLen), true},

		// Distribution advisories and private IDs, which none of those use.
		{"RHSA-2026:1234", false},
		{"SUSE-SU-2026:1234-1", false},
		{"x_foo-1", false},
		{"GO.2026.1", false},

		{"", false},
		{strings.Repeat("A", maxIDLen+1), false},
		{"GHSA 1", false},
		{"MAL-1\n", false},
		{"MAL\u001b[2J", false},
		{"GHSA‐aaaa", false},
		{"../MAL-1", false},
		{"MAL-1/x", false},
	}

	for _, tc := range tests {
		if got := validOSVID(tc.id); got != tc.want {
			t.Errorf("validOSVID(%q) = %v, want %v", tc.id, got, tc.want)
		}
	}
}
