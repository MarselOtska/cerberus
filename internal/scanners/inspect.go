package scanners

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/MarselOtska/cerberus/internal/scanners/sandbox"
)

const (
	// The problems are fixed text for doctor to print.
	problemMissing = "not installed"
	problemVersion = "version could not be read"
	problemInRepo  = "binary is inside the repository under review"

	maxVersionLen = 32

	flagZizmorVersion     = "--version"
	flagActionlintVersion = "-version"

	// The scanner versions this build is written against. Keep them in step with
	// mise.toml and .github/workflows/ci.yml.
	pinnedZizmor     = "1.29.0"
	pinnedActionlint = "1.7.12"
	pinnedGitleaks   = "8.30.1"
	pinnedOSV        = "2.7.1"

	flagGitleaksVersion = "--version"
	flagOSVVersion      = "--version"

	problemNoDB       = "not configured"
	problemDBMissing  = "directory does not exist"
	problemDBUnusable = "is not a readable directory"
	problemDBInRepo   = "is inside, or holds, the repository under review or the temporary directory"
)

// ToolVersion is what doctor reports about one scanner.
type ToolVersion struct {
	Name    string
	Version string
	// Problem is set when Version could not be read.
	Problem string
	// Pinned is the version this build expects.
	Pinned string
}

// Missing reports that the scanner is not installed. Every other problem stops a
// scan.
func (t ToolVersion) Missing() bool {
	return t.Problem == problemMissing
}

// Inspection is the state of the scanning setup on this machine.
type Inspection struct {
	Isolation sandbox.Isolation
	Tools     []ToolVersion
	Database  Database
}

// Database is what doctor reports about the OSV database.
type Database struct {
	// Dir is the real path of the database, or the configured one when it
	// cannot be resolved.
	Dir string
	// Problem is set when the database cannot be used at all.
	Problem string
	// Updated is when the oldest ecosystem file present was written; zero when
	// none is.
	Updated time.Time
	// Ecosystems and Missing list the ecosystems with and without data.
	Ecosystems, Missing []string
}

// Unusable reports a database a scan would stop on. One that is not configured
// only skips the dependency check, with a note; one that is configured and
// missing stops a scan that changes a lockfile.
func (d Database) Unusable() bool {
	return d.Problem == problemDBMissing || d.Problem == problemDBUnusable || d.Problem == problemDBInRepo
}

// inspectDatabase reads the database directory without running anything.
func inspectDatabase(tools Tools) Database {
	db := Database{Dir: tools.OSVDB, Problem: "", Updated: time.Time{}, Ecosystems: nil, Missing: nil}

	if tools.OSVDB == "" {
		db.Problem = problemNoDB

		return db
	}

	dir, err := realDir(tools.OSVDB)
	if err != nil {
		db.Problem = problemDBUnusable
		if errors.Is(err, fs.ErrNotExist) {
			db.Problem = problemDBMissing
		}

		return db
	}

	db.Dir = dir

	if holdsReview(tools.RepoDir, dir) {
		db.Problem = problemDBInRepo

		return db
	}

	for _, eco := range osvEcosystems {
		info, err := os.Stat(osvZip(dir, eco))
		if err != nil || !info.Mode().IsRegular() {
			db.Missing = append(db.Missing, eco)

			continue
		}

		db.Ecosystems = append(db.Ecosystems, eco)

		if db.Updated.IsZero() || info.ModTime().Before(db.Updated) {
			db.Updated = info.ModTime()
		}
	}

	return db
}

// Inspect probes the sandbox and asks each scanner for its version. A scanner
// that is absent or broken is reported in Tools; only a sandbox that cannot run
// at all is an error.
func Inspect(ctx context.Context, tools Tools) (Inspection, error) {
	box, err := sandbox.New()
	if err != nil {
		return Inspection{}, fmt.Errorf("scanners: %w", err)
	}

	dir, err := os.MkdirTemp("", "cerberus-inspect-")
	if err != nil {
		return Inspection{}, fmt.Errorf("scanners: %w", err)
	}
	defer func() { _ = os.RemoveAll(dir) }()

	dir, err = filepath.EvalSymlinks(dir)
	if err != nil {
		return Inspection{}, fmt.Errorf("scanners: %w", err)
	}

	s := session{box: box, dir: dir, timeout: timeoutOf(tools), readOnly: nil, listDirs: false}

	return Inspection{
		Isolation: box.Isolation(),
		Tools: []ToolVersion{
			s.version(ctx, tools, nameZizmor, tools.Zizmor, flagZizmorVersion, pinnedZizmor),
			s.version(ctx, tools, nameActionlint, tools.Actionlint, flagActionlintVersion, pinnedActionlint),
			s.version(ctx, tools, nameGitleaks, tools.Gitleaks, flagGitleaksVersion, pinnedGitleaks),
			s.version(ctx, tools, nameOSVScanner, tools.OSVScanner, flagOSVVersion, pinnedOSV),
		},
		Database: inspectDatabase(tools),
	}, nil
}

func (s session) version(ctx context.Context, tools Tools, name, configured, flag, pinned string) ToolVersion {
	bin, err := resolve(configured, name, tools.RepoDir)

	switch {
	case errors.Is(err, ErrScannerInRepo):
		return ToolVersion{Name: name, Version: "", Problem: problemInRepo, Pinned: pinned}
	case err != nil:
		return ToolVersion{Name: name, Version: "", Problem: problemMissing, Pinned: pinned}
	}

	version, err := s.readVersion(ctx, bin, flag)
	if err != nil {
		return ToolVersion{Name: name, Version: "", Problem: problemVersion, Pinned: pinned}
	}

	return ToolVersion{Name: name, Version: version, Problem: "", Pinned: pinned}
}

// readVersion asks a scanner for its version. A sandbox failure keeps its own
// error, so a timeout still reads as a timeout.
func (s session) readVersion(ctx context.Context, bin, flag string) (string, error) {
	res, err := s.exec(ctx, bin, []string{flag})
	if err != nil {
		return "", err
	}

	if res.ExitCode != 0 {
		return "", ErrVersionMismatch
	}

	version, ok := parseVersion(res.Stdout)
	if !ok {
		return "", ErrVersionMismatch
	}

	return version, nil
}

// requirePinned refuses a scanner that reports another version than this build
// pins, because the adapters read its output and a clean result from a swapped
// binary would pass. The version seen stays out of the error: the binary printed
// it. A binary that lies about its version is not caught here.
func requirePinned(ctx context.Context, s session, bins binaries) error {
	tools := []struct{ name, bin, flag, pinned string }{
		{nameZizmor, bins.zizmor, flagZizmorVersion, pinnedZizmor},
		{nameActionlint, bins.actionlint, flagActionlintVersion, pinnedActionlint},
		{nameGitleaks, bins.gitleaks, flagGitleaksVersion, pinnedGitleaks},
		{nameOSVScanner, bins.osv, flagOSVVersion, pinnedOSV},
	}

	for _, tool := range tools {
		if tool.bin == "" {
			continue
		}

		version, err := s.readVersion(ctx, tool.bin, tool.flag)
		if err != nil {
			return fmt.Errorf("%s: %w", tool.name, err)
		}

		if version != tool.pinned {
			return fmt.Errorf("%s: %w", tool.name, ErrVersionMismatch)
		}
	}

	return nil
}

// RequireIsolation fails unless the sandbox gives full isolation on this machine.
func RequireIsolation() error {
	box, err := sandbox.New()
	if err != nil {
		return fmt.Errorf("scanners: %w", err)
	}

	return checkIsolation(box.Isolation())
}

func checkIsolation(isolation sandbox.Isolation) error {
	if len(isolation.Degraded) > 0 {
		return ErrSandboxDegraded
	}

	return nil
}

// parseVersion takes the last word of the first line, without the "v" that a
// go-installed actionlint prints. doctor prints the result, so it must look like
// a version and nothing else.
func parseVersion(out []byte) (string, bool) {
	first, _, _ := bytes.Cut(out, []byte("\n"))

	fields := bytes.Fields(first)
	if len(fields) == 0 {
		return "", false
	}

	v := bytes.TrimPrefix(fields[len(fields)-1], []byte("v"))
	if len(v) == 0 || len(v) > maxVersionLen || v[0] < '0' || v[0] > '9' {
		return "", false
	}

	for _, c := range v {
		if !isVersionByte(c) {
			return "", false
		}
	}

	return string(v), true
}

func isVersionByte(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		c == '.' || c == '+' || c == '-'
}
