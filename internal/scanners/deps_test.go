//go:build linux || darwin

package scanners

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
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
