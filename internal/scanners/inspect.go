package scanners

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"

	"github.com/MarselOtska/cerberus/internal/scanners/sandbox"
)

const (
	// The problems are fixed text for doctor to print.
	problemMissing = "not installed"
	problemVersion = "version could not be read"

	maxVersionLen = 32
)

// ToolVersion is what doctor reports about one scanner.
type ToolVersion struct {
	Name    string
	Version string
	// Problem is set when Version could not be read.
	Problem string
}

// Inspection is the state of the scanning setup on this machine.
type Inspection struct {
	Isolation sandbox.Isolation
	Tools     []ToolVersion
}

// Inspect probes the sandbox and asks each scanner for its version. A scanner
// that is absent or broken is reported in Tools; only a sandbox that cannot run
// at all is an error.
func Inspect(ctx context.Context, tools Tools) (Inspection, error) {
	box, err := sandbox.New(ctx)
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

	s := session{box: box, dir: dir, timeout: timeoutOf(tools)}

	return Inspection{
		Isolation: box.Isolation(),
		Tools: []ToolVersion{
			s.version(ctx, nameZizmor, tools.Zizmor, "--version"),
			s.version(ctx, nameActionlint, tools.Actionlint, "-version"),
		},
	}, nil
}

func (s session) version(ctx context.Context, name, configured, flag string) ToolVersion {
	bin, err := resolve(configured, name)
	if err != nil {
		return ToolVersion{Name: name, Version: "", Problem: problemMissing}
	}

	res, err := s.exec(ctx, bin, []string{flag})
	if err != nil || res.ExitCode != 0 {
		return ToolVersion{Name: name, Version: "", Problem: problemVersion}
	}

	version, ok := parseVersion(res.Stdout)
	if !ok {
		return ToolVersion{Name: name, Version: "", Problem: problemVersion}
	}

	return ToolVersion{Name: name, Version: version, Problem: ""}
}

// parseVersion takes the last word of the first line. doctor prints the result,
// so it must look like a version and nothing else.
func parseVersion(out []byte) (string, bool) {
	first, _, _ := bytes.Cut(out, []byte("\n"))

	fields := bytes.Fields(first)
	if len(fields) == 0 {
		return "", false
	}

	v := fields[len(fields)-1]
	if len(v) > maxVersionLen || v[0] < '0' || v[0] > '9' {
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
