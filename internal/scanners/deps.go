package scanners

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/sync/errgroup"

	"github.com/MarselOtska/cerberus/internal/review"
)

const (
	nameOSVScanner = "osv-scanner"
	prefixOSV      = "osv/"
	prefixMalware  = "MAL-"
	osvDocs        = "https://osv.dev/vulnerability/"

	// osvConfigPath is an empty config, so an osv-scanner.toml the pull request
	// adds can ignore nothing.
	osvConfigPath = "cerberus/osv-scanner.toml"

	// maxDepFiles and maxDepBytes bound what one side of a dependency scan
	// writes to disk.
	maxDepFiles = 200
	maxDepBytes = 128 << 20

	maxIDLen      = 64
	maxPackageLen = 512

	// osvFound is the exit code osv-scanner uses for "found vulnerabilities".
	osvFound = 1

	// The notes are fixed text: they say what was not scanned, never why in the
	// words of the pull request.
	noteNoDB = "dependencies were not checked for known vulnerabilities: no OSV database is configured (--osv-db)"

	// The deps rules name a changed dependency file osv-scanner does not read
	// here, so the gap shows on that file instead of passing silently.
	prefixDeps         = "deps/"
	ruleNoLockfile     = prefixDeps + "no-lockfile"
	messageNoLockfile  = "a dependency manifest changed without a lockfile Cerberus checks next to it, so its dependencies were not checked for known vulnerabilities"
	ruleUnsupported    = prefixDeps + "unsupported"
	messageUnsupported = "a dependency file of an ecosystem Cerberus does not check changed, so its dependencies were not checked for known vulnerabilities"
)

// osvEcosystems are the ecosystems Cerberus reads lockfiles for. Each needs
// osv-scalibr/<ecosystem>/all.zip in the database directory.
var osvEcosystems = []string{"Go", "PyPI", "crates.io", "npm"} //nolint:gochecknoglobals // fixed table

// ValidNote reports whether a note is one Run can write. Replay uses it because
// a note is printed as trusted text.
func ValidNote(s string) bool {
	return s == noteNoDB
}

// lockfileKind says how osv-scanner reads a lockfile.
type lockfileKind struct {
	// parseAs is the file name osv-scanner's -L flag knows the format by.
	parseAs   string
	ecosystem string
}

// lockfileOf names the lockfile formats Cerberus checks. A manifest such as
// package.json pins no versions, so it is not one.
func lockfileOf(p string) (lockfileKind, bool) {
	base := strings.ToLower(path.Base(p))

	switch base {
	case "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock":
		return lockfileKind{parseAs: base, ecosystem: "npm"}, true
	case "npm-shrinkwrap.json":
		// npm prefers a shrinkwrap to package-lock.json; the format is the same.
		return lockfileKind{parseAs: "package-lock.json", ecosystem: "npm"}, true
	case "poetry.lock", "uv.lock", "pdm.lock", "pylock.toml":
		return lockfileKind{parseAs: base, ecosystem: "PyPI"}, true
	case "pipfile.lock":
		return lockfileKind{parseAs: "Pipfile.lock", ecosystem: "PyPI"}, true
	case "go.mod":
		return lockfileKind{parseAs: "go.mod", ecosystem: "Go"}, true
	case "cargo.lock":
		return lockfileKind{parseAs: "Cargo.lock", ecosystem: "crates.io"}, true
	}

	if strings.HasPrefix(base, "requirements") && strings.HasSuffix(base, ".txt") {
		return lockfileKind{parseAs: "requirements.txt", ecosystem: "PyPI"}, true
	}

	// PEP 751 names a lockfile pylock.<name>.toml when there is more than one.
	if strings.HasPrefix(base, "pylock.") && strings.HasSuffix(base, ".toml") {
		return lockfileKind{parseAs: "pylock.toml", ecosystem: "PyPI"}, true
	}

	return lockfileKind{parseAs: "", ecosystem: ""}, false
}

// manifestOf names the manifests of the ecosystems Cerberus checks. A manifest
// lists dependencies without pinning them; only its lockfile can be checked.
func manifestOf(p string) (string, bool) {
	switch strings.ToLower(path.Base(p)) {
	case "package.json":
		return "npm", true
	case "pyproject.toml", "pipfile", "setup.py", "setup.cfg":
		return "PyPI", true
	case "cargo.toml":
		return "crates.io", true
	}

	return "", false
}

// unsupportedDepFile names the dependency files of ecosystems Cerberus does
// not check: Maven, Gradle, RubyGems, Packagist, Hex, Pub, CRAN, NuGet, Conan,
// Hackage, CocoaPods and SwiftPM.
func unsupportedDepFile(p string) bool {
	base := strings.ToLower(path.Base(p))

	switch base {
	case "pom.xml", "build.gradle", "build.gradle.kts", "gradle.lockfile", "buildscript-gradle.lockfile",
		"verification-metadata.xml", "gemfile", "gemfile.lock", "gems.rb", "gems.locked", "composer.json",
		"composer.lock", "mix.exs", "mix.lock", "pubspec.yaml", "pubspec.lock", "renv.lock", "packages.config",
		"packages.lock.json", "conanfile.txt", "conanfile.py", "conan.lock", "cabal.project.freeze",
		"stack.yaml.lock", "podfile", "podfile.lock", "package.swift", "package.resolved",
		// osv-scanner 2.7.1 reads neither: bun.lockb is binary (bun.lock, the
		// text format, is a lockfile), and deno.lock has no extractor.
		"bun.lockb", "deno.lock":
		return true
	}

	return strings.HasSuffix(base, ".deps.json") || strings.HasSuffix(base, ".csproj")
}

// uncheckedDeps reports each changed dependency file the scan cannot check: a
// manifest with no changed lockfile of its ecosystem in its directory or one
// above it, and any dependency file of an unsupported ecosystem.
func uncheckedDeps(paths []string, head []depTarget) []review.Finding {
	var findings []review.Finding

	for _, p := range paths {
		rule := ""

		if eco, ok := manifestOf(p); ok && !lockedBy(p, eco, head) {
			rule = ruleNoLockfile
		} else if unsupportedDepFile(p) {
			rule = ruleUnsupported
		}

		if rule == "" {
			continue
		}

		findings = append(findings, review.Finding{
			RuleID: rule, Severity: review.SeverityLow, Path: review.NewUntrusted(p), Line: 0,
			Message: Message(rule), Evidence: review.NewUntrusted(""), Reviewers: nil,
		})
	}

	return findings
}

// lockedBy reports whether a changed lockfile of the ecosystem sits in the
// manifest's directory or one above it, as a workspace lockfile does.
func lockedBy(manifest, ecosystem string, head []depTarget) bool {
	dir := path.Dir(manifest)

	return slices.ContainsFunc(head, func(t depTarget) bool {
		if t.kind.ecosystem != ecosystem {
			return false
		}

		lockDir := path.Dir(t.path)

		return lockDir == "." || lockDir == dir || strings.HasPrefix(dir, lockDir+"/")
	})
}

// validUnchecked checks a deps finding read back from a trace.
func validUnchecked(ruleID, file string, line int, severity review.Severity) bool {
	if line != 0 || severity != review.SeverityLow || file == "." || !isSafePath(file) {
		return false
	}

	_, manifest := manifestOf(file)

	return (ruleID == ruleNoLockfile && manifest) || (ruleID == ruleUnsupported && unsupportedDepFile(file))
}

// depFile is one lockfile of one side.
type depFile struct {
	path    string
	kind    lockfileKind
	content string
}

// depTarget is a lockfile to write for osv-scanner, at name in the side
// directory.
type depTarget struct {
	name string
	depFile
}

// depPlan is what the dependency scan looks at.
type depPlan struct {
	head, base []depTarget
	// baseOf maps a head lockfile to the base lockfile it came from.
	baseOf map[string]string
}

// depHit is one vulnerability osv-scanner reported in one lockfile.
type depHit struct {
	path, ecosystem, name, version, id string
}

// planDeps lists the changed lockfiles and, for each, the base lockfile it
// came from: its rename source from any directory, or itself, when base has it
// in the same format.
func planDeps(in Input) (depPlan, []review.Finding, error) {
	oldPath := make(map[string]string, len(in.Renames))
	for _, r := range in.Renames {
		oldPath[r.New.Raw()] = r.Old.Raw()
	}

	paths := make([]string, 0, len(in.Changed))
	for _, p := range in.Changed {
		paths = append(paths, p.Raw())
	}

	slices.Sort(paths)
	paths = slices.Compact(paths)

	plan := depPlan{head: nil, base: nil, baseOf: map[string]string{}}
	added := map[string]bool{}

	for _, p := range paths {
		kind, ok := lockfileOf(p)
		if !ok {
			continue
		}

		content, ok := in.Head.File(review.NewUntrusted(p))
		if !isSafePath(p) || !ok {
			return depPlan{}, nil, fmt.Errorf("changed lockfile: %w", ErrTree)
		}

		plan.head = append(plan.head, depTarget{name: depName(len(plan.head), kind), depFile: depFile{path: p, kind: kind, content: content.Raw()}})

		old, baseContent, ok := baseLockfile(in, oldPath, p, kind)
		if !ok {
			continue
		}

		plan.baseOf[p] = old

		if !added[old] {
			added[old] = true
			plan.base = append(plan.base, depTarget{name: depName(len(plan.base), kind), depFile: depFile{path: old, kind: kind, content: baseContent}})
		}
	}

	if len(plan.head) > maxDepFiles || len(plan.base) > maxDepFiles || depBytes(plan.head) > maxDepBytes || depBytes(plan.base) > maxDepBytes {
		return depPlan{}, nil, ErrTooLarge
	}

	unchecked := uncheckedDeps(paths, plan.head)
	if slices.ContainsFunc(unchecked, func(f review.Finding) bool { return !isSafePath(f.Path.Raw()) }) {
		return depPlan{}, nil, fmt.Errorf("changed dependency file: %w", ErrTree)
	}

	return plan, unchecked, nil
}

// baseLockfile finds the base lockfile a head lockfile came from: its rename
// source, or the same path, when base has it in the same format.
func baseLockfile(in Input, oldPath map[string]string, p string, kind lockfileKind) (string, string, bool) {
	old, moved := oldPath[p]
	if !moved || !isSafePath(old) {
		old = p
	}

	if oldKind, ok := lockfileOf(old); !ok || oldKind != kind {
		return "", "", false
	}

	content, ok := in.Base.File(review.NewUntrusted(old))
	if !ok {
		return "", "", false
	}

	return old, content.Raw(), true
}

func depName(i int, kind lockfileKind) string {
	return strconv.Itoa(i) + "/" + kind.parseAs
}

func depBytes(targets []depTarget) int {
	n := 0
	for _, t := range targets {
		n += len(t.content)
	}

	return n
}

// osvDatabase finds the database and keeps the plan only when it can be
// checked. No database configured skips the scan with a note: Cerberus never
// downloads one. A configured database that is missing, or lacks an ecosystem
// a changed lockfile needs, is an error, because the operator asked for the
// check and a failed download must not turn it off. A database inside the
// repository under review is refused, as a scanner binary there is, and so is
// one that holds the repository or the temporary directory: the sandbox grants
// osv-scanner read access to all of it.
func osvDatabase(tools Tools, plan depPlan) (string, depPlan, []string, error) {
	if len(plan.head) == 0 {
		return "", plan, nil, nil
	}

	if tools.OSVDB == "" {
		return "", depPlan{head: nil, base: nil, baseOf: nil}, []string{noteNoDB}, nil
	}

	db, err := realDir(tools.OSVDB)
	if errors.Is(err, fs.ErrNotExist) {
		return "", depPlan{}, nil, fmt.Errorf("osv database directory does not exist: %w", ErrDatabaseMissing)
	}

	if err != nil {
		return "", depPlan{}, nil, fmt.Errorf("osv database: %w", ErrDatabaseMissing)
	}

	if holdsReview(tools.RepoDir, db) {
		return "", depPlan{}, nil, ErrDatabaseInRepo
	}

	for _, t := range plan.head {
		if !hasEcosystem(db, t.kind.ecosystem) {
			return "", depPlan{}, nil, fmt.Errorf("osv database has no %s data: %w", t.kind.ecosystem, ErrDatabaseMissing)
		}
	}

	return db, plan, nil, nil
}

// holdsReview reports whether db lies inside the repository, or holds the
// repository or the temporary directory scans write into.
func holdsReview(repoDir, db string) bool {
	if repoDir != "" && (insideRepo(repoDir, filepath.Join(db, "x")) || insideRepo(db, filepath.Join(repoDir, "x"))) {
		return true
	}

	tmp, err := filepath.EvalSymlinks(os.TempDir())
	if err != nil {
		return true
	}

	return insideRepo(db, filepath.Join(tmp, "x"))
}

// realDir resolves a directory to its real path, which the sandbox grants.
func realDir(dir string) (string, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", fmt.Errorf("resolve: %w", err)
	}

	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", fmt.Errorf("resolve: %w", err)
	}

	info, err := os.Stat(resolved)
	if err != nil {
		return "", fmt.Errorf("stat: %w", err)
	}

	if !info.IsDir() {
		return "", fmt.Errorf("not a directory: %w", fs.ErrInvalid)
	}

	return resolved, nil
}

// osvZip is where osv-scanner looks for one ecosystem's data offline.
func osvZip(db, ecosystem string) string {
	return filepath.Join(db, "osv-scalibr", ecosystem, "all.zip")
}

// hasEcosystem checks for the ecosystem's data before osv-scanner runs: without
// it, osv-scanner fails rather than skipping the ecosystem.
func hasEcosystem(db, ecosystem string) bool {
	info, err := os.Stat(osvZip(db, ecosystem))

	return err == nil && info.Mode().IsRegular()
}

// depSide is one side of the dependency scan.
type depSide struct {
	session session
	targets []depTarget
	files   map[string]depFile
	hits    []depHit
}

// scanDeps runs osv-scanner on both sides and returns the vulnerabilities head
// adds.
func scanDeps(ctx context.Context, bin, db string, head, base session, plan depPlan) ([]review.Finding, error) {
	sides := []*depSide{
		{session: head, targets: plan.head, files: nil, hits: nil},
		{session: base, targets: plan.base, files: nil, hits: nil},
	}

	group, groupCtx := errgroup.WithContext(ctx)
	group.SetLimit(maxParallel)

	for _, side := range sides {
		files, err := materializeDeps(side.session.dir, side.targets)
		if err != nil {
			return nil, err
		}

		side.files = files
		side.session.readOnly = []string{db}
		// osv-scanner opens / before it reads a lockfile, and fails without it.
		side.session.listDirs = true

		if len(files) > 0 {
			group.Go(func() error { return side.run(groupCtx, bin, db) })
		}
	}

	if err := group.Wait(); err != nil {
		return nil, fmt.Errorf("scanners: %w", err)
	}

	return newDeps(sides[0].hits, sides[1].hits, plan.baseOf), nil
}

// materializeDeps writes one side's lockfiles under names Cerberus chose, and an
// empty osv-scanner config.
func materializeDeps(dir string, targets []depTarget) (map[string]depFile, error) {
	if err := os.Mkdir(dir, dirMode); err != nil {
		return nil, fmt.Errorf("create scan directory: %w", ErrTree)
	}

	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("open scan directory: %w", ErrTree)
	}
	defer func() { _ = root.Close() }()

	if err := writeFile(root, osvConfigPath, ""); err != nil {
		return nil, err
	}

	files := make(map[string]depFile, len(targets))

	for _, t := range targets {
		if err := writeFile(root, t.name, t.content); err != nil {
			return nil, err
		}

		files[t.name] = t.depFile
	}

	return files, nil
}

func (s *depSide) run(ctx context.Context, bin, db string) error {
	res, err := s.session.exec(ctx, bin, osvArgs(db, s.targets))
	if err != nil {
		return fmt.Errorf("%s: %w", nameOSVScanner, err)
	}

	if res.ExitCode != 0 && res.ExitCode != osvFound {
		return fmt.Errorf("%s: exit code %d: %w", nameOSVScanner, res.ExitCode, ErrScannerFailed)
	}

	hits, err := parseOSV(res.Stdout, s.session.dir, s.files)
	if err != nil {
		return fmt.Errorf("%s: %w", nameOSVScanner, err)
	}

	// The exit code and the report must agree, or one of them is wrong.
	if (res.ExitCode == osvFound) != (len(hits) > 0) {
		return fmt.Errorf("%s: exit code disagrees with the report: %w", nameOSVScanner, ErrMalformedOutput)
	}

	if err := checkListed(hits, s.files); err != nil {
		return fmt.Errorf("%s: %w", nameOSVScanner, err)
	}

	s.hits = hits

	return nil
}

// osvArgs scans exactly the given lockfiles, offline, with an empty config, and
// reports every vulnerability, even ones a config could have marked as ignored.
// Call analysis is off: it would build and read the pull request's code.
func osvArgs(db string, targets []depTarget) []string {
	args := []string{
		"scan", "source",
		"--offline",
		"--local-db-path=" + db,
		"--config=" + osvConfigPath,
		"--format=json",
		"--all-vulns",
		"--no-call-analysis=all",
		"--allow-no-lockfiles",
	}

	for _, t := range targets {
		args = append(args, "-L", t.kind.parseAs+":./"+t.name)
	}

	return args
}

// The report fields Cerberus reads. Others are ignored: osv-scanner adds fields
// in minor versions, and every field read is checked below.
type osvOutput struct {
	Results *[]osvResult `json:"results"`
}

type osvResult struct {
	Source struct {
		Path string `json:"path"`
		Type string `json:"type"`
	} `json:"source"`
	Packages []osvPackage `json:"packages"`
}

type osvPackage struct {
	Package struct {
		Name      string `json:"name"`
		Version   string `json:"version"`
		Ecosystem string `json:"ecosystem"`
	} `json:"package"`
	Vulnerabilities []struct {
		ID string `json:"id"`
	} `json:"vulnerabilities"`
}

// parseOSV reads osv-scanner's JSON. A result about a file Cerberus did not
// give it, an ecosystem other than the lockfile's, or an ID outside the charset
// of OSV IDs is ErrMalformedOutput: the report cannot be trusted.
func parseOSV(data []byte, dir string, files map[string]depFile) ([]depHit, error) {
	dec := json.NewDecoder(bytes.NewReader(data))

	var out osvOutput
	if err := dec.Decode(&out); err != nil || out.Results == nil {
		return nil, ErrMalformedOutput
	}

	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, ErrMalformedOutput
	}

	var hits []depHit

	for _, r := range *out.Results {
		name, ok := strings.CutPrefix(r.Source.Path, dir+"/")
		file, known := files[name]

		if !ok || !known || r.Source.Type != "lockfile" {
			return nil, ErrMalformedOutput
		}

		for _, p := range r.Packages {
			found, err := packageHits(file, p)
			if err != nil {
				return nil, err
			}

			hits = append(hits, found...)
		}
	}

	return hits, nil
}

// packageHits checks one package of the report. It takes the name and version
// as osv-scanner gives them; checkListed later rejects a report that names a
// package the lockfile does not.
func packageHits(file depFile, p osvPackage) ([]depHit, error) {
	pkg := p.Package
	if pkg.Ecosystem != file.kind.ecosystem || !validPackageText(pkg.Name) || !validPackageText(pkg.Version) {
		return nil, ErrMalformedOutput
	}

	hits := make([]depHit, 0, len(p.Vulnerabilities))

	for _, v := range p.Vulnerabilities {
		if !validOSVID(v.ID) {
			return nil, ErrMalformedOutput
		}

		hits = append(hits, depHit{path: file.path, ecosystem: pkg.Ecosystem, name: pkg.Name, version: pkg.Version, id: v.ID})
	}

	return hits, nil
}

// validPackageText bounds a package name or version. Both come from the
// lockfile, so they stay Untrusted evidence.
func validPackageText(s string) bool {
	return s != "" && len(s) <= maxPackageLen && utf8.ValidString(s)
}

// checkListed is ErrMalformedOutput unless every hit names a package and a
// version that appear in the lockfile it was reported for, so a confused or
// crafted report cannot invent a finding. It fails rather than drop the hit: a
// name the check cannot see, such as one written with a JSON or TOML escape,
// may be a real package, and dropping it would hide the finding.
//
// A name or version must appear as a whole term, not inside a longer one. The
// check does not prove that the name and the version belong together, and a
// name may still be a whole term inside a longer name that has a "/" or "@"
// (core in @babel/core).
//
// osv-scanner 2.7.1 reports a Go version without go.mod's "v" (v1.2.3 is
// 1.2.3), and a PyPI name in its PEP 503 form (Django_REST.Framework is
// django-rest-framework), so both are matched that way. It reports no stdlib
// package for a go.mod go or toolchain line.
func checkListed(hits []depHit, files map[string]depFile) error {
	byPath := make(map[string]depFile, len(files))
	for _, f := range files {
		byPath[f.path] = f
	}

	names := map[string][]string{}
	versions := map[string][]string{}

	for _, h := range hits {
		names[h.path] = append(names[h.path], reportedName(h.ecosystem, h.name))
		versions[h.path] = append(versions[h.path], h.version)
	}

	// In path order, so the same report always fails with the same error.
	for _, p := range slices.Sorted(maps.Keys(names)) {
		if err := checkFile(byPath[p], names[p], versions[p]); err != nil {
			return err
		}
	}

	return nil
}

// checkFile is ErrMalformedOutput unless every name and every version is a
// whole term in the lockfile f. A path no lockfile has is empty, so it fails.
func checkFile(f depFile, names, versions []string) error {
	foundNames, err := presentTerms(reportedName(f.kind.ecosystem, f.content), names, false, notTermByte)
	if err != nil {
		return err
	}

	foundVersions, err := presentTerms(f.content, versions, true, versionEnd(f.kind.ecosystem))
	if err != nil {
		return err
	}

	for _, n := range names {
		if !foundNames[n] {
			return ErrMalformedOutput
		}
	}

	for _, v := range versions {
		if !foundVersions[v] {
			return ErrMalformedOutput
		}
	}

	return nil
}

// versionEnd reports whether c can follow a version. An npm version cannot
// hold "_", so it also ends one: pnpm lockfile v5 writes a package with peer
// dependencies as /foo/1.0.0_react@18.0.0.
func versionEnd(ecosystem string) func(byte) bool {
	if ecosystem == "npm" {
		return func(c byte) bool { return c == '_' || !termByte(c) }
	}

	return notTermByte
}

// reportedName puts text in the form osv-scanner reports names in: PEP 503
// for PyPI, as written for the other ecosystems.
func reportedName(ecosystem, s string) string {
	if ecosystem != "PyPI" {
		return s
	}

	var b strings.Builder

	b.Grow(len(s))

	inRun := false

	for i := range len(s) {
		c := s[i]

		switch {
		case c == '-' || c == '_' || c == '.':
			if !inRun {
				b.WriteByte('-')
			}

			inRun = true

			continue
		case c >= 'A' && c <= 'Z':
			c += 'a' - 'A'
		}

		inRun = false

		b.WriteByte(c)
	}

	return b.String()
}

// termWork bounds the work presentTerms may do per byte of text. A real 1 MB
// package-lock.json with every one of its packages a hit needs under 5 units
// per byte; a lockfile crafted with many terms that share their first two
// bytes would need hundreds.
const termWork = 32

// presentTerms reports which terms appear in text as whole terms: where
// termStart allows one to start, and with a byte endsTerm accepts (or the end
// of text) just after. afterV lets a term start at the digit after a lone "v",
// as a go.mod version does. It reads text once, trying at each start only the
// lengths of the terms that begin with the same two bytes, so a report naming
// many packages does not cost one pass per package. Past termWork units per
// byte it stops with ErrTooLarge.
func presentTerms(text string, terms []string, afterV bool, endsTerm func(byte) bool) (map[string]bool, error) {
	ix := newTermIndex(terms)
	found := make(map[string]bool, len(ix.want))
	budget := termWork * (len(text) + maxPackageLen)

	for i := 0; i < len(text) && len(found) < len(ix.want); i++ {
		if !ix.first[text[i]] || !termStart(text, i, afterV) {
			continue
		}

		if ix.one[text[i]] && (i+1 == len(text) || endsTerm(text[i+1])) {
			found[text[i:i+1]] = true
		}

		if i+1 < len(text) {
			budget -= 1 + matchAt(text, i, ix.lengths[pairAt(text, i)], ix.want, found, endsTerm)
		}

		if budget < 0 {
			return nil, ErrTooLarge
		}
	}

	return found, nil
}

// termIndex holds the terms presentTerms looks for. first and one let it skip,
// in one read, most places a term can start (spaces, quotes); lengths, keyed by
// a term's first two bytes, holds the lengths a longer term starting there can
// have, sorted.
type termIndex struct {
	want       map[string]bool
	first, one [256]bool
	lengths    [][]int
}

func newTermIndex(terms []string) *termIndex {
	ix := &termIndex{want: make(map[string]bool, len(terms)), lengths: make([][]int, 1<<16)}

	for _, t := range terms {
		if t == "" || ix.want[t] {
			continue
		}

		ix.want[t] = true
		ix.first[t[0]] = true

		if len(t) == 1 {
			ix.one[t[0]] = true

			continue
		}

		k := pairAt(t, 0)
		ix.lengths[k] = append(ix.lengths[k], len(t))
	}

	for k, ls := range ix.lengths {
		if len(ls) > 1 {
			slices.Sort(ls)
			ix.lengths[k] = slices.Compact(ls)
		}
	}

	return ix
}

// pairAt is the two bytes at s[i], as an index into presentTerms' lengths.
func pairAt(s string, i int) int { return int(s[i])<<8 | int(s[i+1]) }

// matchAt records each wanted term that starts at text[i] and ends before a
// byte endsTerm accepts. lengths is sorted. It returns the work done: one unit
// per length tried, and one per byte looked up.
func matchAt(text string, i int, lengths []int, want, found map[string]bool, endsTerm func(byte) bool) int {
	work := 0

	for _, n := range lengths {
		end := i + n
		if end > len(text) {
			break
		}

		work++

		if end < len(text) && !endsTerm(text[end]) {
			continue
		}

		work += n

		if s := text[i:end]; want[s] {
			found[s] = true
		}
	}

	return work
}

// termStart reports whether a term can start at text[i]: at the start, after a
// byte that is not part of a term, or, if afterV, at the digit after a lone
// "v".
func termStart(text string, i int, afterV bool) bool {
	if i == 0 || !termByte(text[i-1]) {
		return true
	}

	return afterV && text[i-1] == 'v' && (i == 1 || !termByte(text[i-2])) && text[i] >= '0' && text[i] <= '9'
}

// notTermByte reports whether c cannot be part of a package name or version.
func notTermByte(c byte) bool { return !termByte(c) }

// termByte reports whether c can be part of a package name or version: an
// ASCII letter or digit, or one of - . _ +.
func termByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
		c == '-' || c == '.' || c == '_' || c == '+'
}

// validOSVID accepts the IDs of the OSV ecosystems Cerberus reads: ASCII
// letters, digits and dashes. Every prefix the OSV schema 1.9.2 lists fits. The
// schema also allows ":", "_" and ".", which only distribution advisories (such
// as RHSA-2026:1234) and the private x_ prefix use; neither is in the Go, PyPI,
// crates.io or npm data. IDs are printed as trusted text.
func validOSVID(s string) bool {
	if s == "" || len(s) > maxIDLen {
		return false
	}

	for i := range len(s) {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}

	return true
}

type depKey struct {
	path, ecosystem, name, version, id string
}

// newDeps subtracts base from head as multisets of (ecosystem, package,
// version, ID) per lockfile, with each head lockfile compared to the base one it
// came from. What is left is one finding per vulnerable package.
func newDeps(head, base []depHit, baseOf map[string]string) []review.Finding {
	known := map[depKey]int{}
	for _, h := range base {
		known[depKey(h)]++
	}

	seen := map[depKey]bool{}

	var findings []review.Finding

	for _, h := range head {
		from, ok := baseOf[h.path]
		if ok {
			k := depKey{from, h.ecosystem, h.name, h.version, h.id}
			if known[k] > 0 {
				known[k]--

				continue
			}
		}

		k := depKey(h)
		if seen[k] {
			continue
		}

		seen[k] = true

		id := prefixOSV + h.id
		findings = append(findings, review.Finding{
			RuleID:    id,
			Severity:  osvSeverity(h.id),
			Path:      review.NewUntrusted(h.path),
			Line:      0,
			Message:   Message(id),
			Evidence:  review.NewUntrusted(h.name + "@" + h.version),
			Reviewers: nil,
		})
	}

	slices.SortStableFunc(findings, compareFindings)

	return findings
}

// osvSeverity rates a malicious package High and a known vulnerability Medium:
// installing malware runs it, a vulnerability needs a path to it.
func osvSeverity(id string) review.Severity {
	if strings.HasPrefix(id, prefixMalware) {
		return review.SeverityHigh
	}

	return review.SeverityMedium
}
