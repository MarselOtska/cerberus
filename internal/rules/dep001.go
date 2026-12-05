package rules

import (
	"bytes"
	"encoding/json"
	"path"
	"strings"

	"github.com/MarselOtska/cerberus/internal/changeset"
	"github.com/MarselOtska/cerberus/internal/review"
)

// DEP001ID is the rule ID of DEP-001, a new dependency with an install
// script.
const DEP001ID = "DEP-001"

const (
	depNew       = "Dependency: new package version with an install script, which runs when the package is installed"
	depParse     = "Lockfile: file could not be parsed, so install scripts could not be checked"
	depUnchecked = "Lockfile: the file uses a form this rule does not read or is too large, so install scripts could not be checked"
	depOmitted   = "Lockfile: more than 50 new package versions have install scripts; the rest of the file is not reported"
)

// maxLockBytes is the largest blob the git tree serves; maxLockEntries caps
// the packages read from one lockfile. Past either the file is one "could
// not be checked" finding.
const (
	maxLockBytes   = 32 << 20
	maxLockEntries = 200_000
)

// maxLockFindings caps the findings of one lockfile; the next is one
// depOmitted finding. depOmitted names the number.
const maxLockFindings = 50

// lockKind is a lockfile format DEP-001 reads.
type lockKind int

const (
	lockNone lockKind = iota
	lockNPM
	lockPNPM
)

// lockKindOf matches a lockfile by name, at any depth, without case.
func lockKindOf(p string) lockKind {
	switch strings.ToLower(path.Base(p)) {
	case "package-lock.json", "npm-shrinkwrap.json":
		return lockNPM
	case "pnpm-lock.yaml":
		return lockPNPM
	default:
		return lockNone
	}
}

// lockEntry is a package that runs a script on install: its identity, path
// and version as the lockfile keys it, and the index of the line of its key.
type lockEntry struct {
	key string
	at  int
}

// dep001 reports each package version in an npm or pnpm lockfile that runs
// an install script and that the base lockfile at the same path did not
// list, or listed without the script: npm's hasInstallScript, pnpm's
// requiresBuild. A lockfile that does not parse, or uses a form the reader
// does not model, is one finding. Medium. Every finding's evidence goes
// through maskFindings here.
func dep001(f changeset.File, base, head Tree) []review.Finding {
	kind := lockKindOf(f.NewPath.Raw())
	if kind == lockNone || f.Status == changeset.StatusDeleted {
		return nil
	}

	content, ok := fileAt(head, f.NewPath)
	if !ok {
		return nil
	}

	lines := splitLines(content)

	entries, read, form := lockEntries(kind, content)

	var out []review.Finding

	switch read {
	case readUnparsed:
		out = []review.Finding{unparsed(DEP001ID, depParse, f)}
	case readUnchecked:
		if form >= 0 && form < len(lines) {
			out = []review.Finding{citeFinding(DEP001ID, depUnchecked, f.Path(), lines, form, -1)}
		} else {
			out = []review.Finding{unparsed(DEP001ID, depUnchecked, f)}
		}
	case readOK:
		out = newEntries(f.Path(), entries, baseEntries(kind, f, base), lines)
	}

	if len(out) == 0 {
		return nil
	}

	for i := range out {
		out[i].Severity = review.SeverityMedium
	}

	return maskFindings(out, nil)
}

func newEntries(p review.Untrusted, entries []lockEntry, before map[string]bool, lines []textLine) []review.Finding {
	var out []review.Finding

	for _, e := range entries {
		if before[e.key] || e.at < 0 || e.at >= len(lines) {
			continue
		}

		if len(out) == maxLockFindings {
			return append(out, citeFinding(DEP001ID, depOmitted, p, lines, e.at, -1))
		}

		out = append(out, citeFinding(DEP001ID, depNew, p, lines, e.at, -1))
	}

	return out
}

// baseEntries are the keys of the packages with install scripts in the base
// lockfile at f's new path; none when f is new, or the base does not have
// or read it.
func baseEntries(kind lockKind, f changeset.File, base Tree) map[string]bool {
	out := map[string]bool{}

	if f.Status == changeset.StatusAdded {
		return out
	}

	content, ok := fileAt(base, f.NewPath)
	if !ok {
		return out
	}

	entries, read, _ := lockEntries(kind, content)
	if read != readOK {
		return out
	}

	for _, e := range entries {
		out[e.key] = true
	}

	return out
}

func lockEntries(kind lockKind, content review.Untrusted) ([]lockEntry, hookRead, int) {
	if content.Len() > maxLockBytes {
		return nil, readUnchecked, -1
	}

	if kind == lockPNPM {
		return pnpmEntries(content)
	}

	return npmEntries(content)
}

// npmPackage is the part of a package-lock.json packages entry DEP-001
// reads.
type npmPackage struct {
	Version          string `json:"version"`
	HasInstallScript bool   `json:"hasInstallScript"`
}

// npmEntries reads the packages object of a package-lock.json or
// npm-shrinkwrap.json, lockfile version 2 or 3, in one pass of a decoder.
// The file must be valid JSON. A version 1 lockfile has no packages object
// and records no install scripts, so it gives no entries.
func npmEntries(content review.Untrusted) ([]lockEntry, hookRead, int) {
	text := []byte(content.Raw())
	if !json.Valid(text) {
		return nil, readUnparsed, -1
	}

	dec := json.NewDecoder(bytes.NewReader(text))
	if !delim(dec, '{') {
		return nil, readUnparsed, -1
	}

	starts := lineStarts(text)

	var out []lockEntry

	for dec.More() {
		name, ok := stringToken(dec)
		if !ok {
			return nil, readUnparsed, -1
		}

		if name != "packages" {
			if !skipValue(dec) {
				return nil, readUnparsed, -1
			}

			continue
		}

		entries, read := npmPackages(dec, starts)
		if read != readOK {
			return nil, read, -1
		}

		out = entries
	}

	return out, readOK, -1
}

// npmPackages reads the members of the packages object, each with the line
// of its key.
func npmPackages(dec *json.Decoder, starts []int) ([]lockEntry, hookRead) {
	if !delim(dec, '{') {
		return nil, readUnparsed
	}

	var out []lockEntry

	for n := 0; dec.More(); n++ {
		if n == maxLockEntries {
			return nil, readUnchecked
		}

		key, ok := stringToken(dec)
		if !ok {
			return nil, readUnparsed
		}

		at, _ := lineAt(starts, int(dec.InputOffset())-1)

		var pkg npmPackage
		if dec.Decode(&pkg) != nil {
			return nil, readUnparsed
		}

		if key != "" && pkg.HasInstallScript {
			out = append(out, lockEntry{key: key + "@" + pkg.Version, at: at})
		}
	}

	if !delim(dec, '}') {
		return nil, readUnparsed
	}

	return out, readOK
}
