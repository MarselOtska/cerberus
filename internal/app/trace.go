package app

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"sync"

	"github.com/MarselOtska/cerberus/internal/changeset"
	"github.com/MarselOtska/cerberus/internal/config"
	"github.com/MarselOtska/cerberus/internal/decide"
	"github.com/MarselOtska/cerberus/internal/pack"
	"github.com/MarselOtska/cerberus/internal/review"
	"github.com/MarselOtska/cerberus/internal/rules"
	"github.com/MarselOtska/cerberus/internal/scanners"
	"github.com/MarselOtska/cerberus/internal/suppress"
)

// traceFormat is the version in meta.json. Replay rejects any other, so a
// change to the layout below must bump it.
const traceFormat = 5

// The trace's file names. They are fixed, never derived from the change.
// diff.patch is the one file that holds PR bytes unencoded: it is the raw
// diff, byte-exact because replay feeds it to changeset.Parse as the scan
// did, and nothing prints it. The JSON files base64-encode every string the
// change controls.
//
// No file holds a secret gitleaks found: write masks each one in every string
// the change controls, diff.patch included, line by line so the diff still
// parses with the same line numbers. The findings come masked from scan, which
// masks them once, so write leaves them as they are. Replay runs the rules over
// the masked text, so its output equals the scan's, which printed the findings
// masked too.
//
// Content no secret scan read, such as an archive or a file over gitleaks' cap,
// may hold a secret nothing found, so no file holds it: its reads, its commit
// message and its section of diff.patch are replaced with a placeholder, and
// scanners.json lists its path. Replay's rules see the placeholder there.
const (
	fileMeta     = "meta.json"
	fileDiff     = "diff.patch"
	fileCommits  = "commits.json"
	fileReads    = "reads.json"
	fileFindings = "findings.json"
	fileScanners = "scanners.json"
)

const (
	sideBase = "base"
	sideHead = "head"
)

// ErrTraceDir means the --trace directory exists and is not empty, so
// writing into it could mix two traces or overwrite a user's files.
var ErrTraceDir = errors.New("trace directory must not exist or be empty")

// The JSON shapes of the trace. Every string the change controls is a
// []byte, which encoding/json writes as standard base64: the dump is exact
// for invalid UTF-8 and inert when someone cats it in a terminal (T10).
type (
	traceMeta struct {
		Format   int    `json:"format"`
		Cerberus string `json:"cerberus"`
		Base     string `json:"base"`
		Head     string `json:"head"`
		FailOn   string `json:"fail_on"`
		Fork     bool   `json:"fork"`
		// Suppressions are the base config's, which the scan applied, so
		// replay needs no config. A pointer, so a trace without the key is
		// refused rather than read as none; a trace of S12 lacks it, and an
		// S12 decoder refuses this key, so the format number stays.
		Suppressions *[]traceSuppression `json:"suppressions"`
		// AllowRemoteMCP is the base config's rules.AGT-005.allow_remote_mcp,
		// required like Suppressions. Each host is ASCII that
		// config.ValidHost accepts, so it is written as it is.
		AllowRemoteMCP *[]string `json:"allow_remote_mcp"`
	}

	// traceSuppression is a suppress.Entry. The rule is one of a fixed set
	// of ASCII shapes; the path and the reason are base64 like the change's
	// strings, so the dump stays inert in a terminal (T10).
	traceSuppression struct {
		Rule   string `json:"rule"`
		Path   []byte `json:"path"`
		Reason []byte `json:"reason"`
	}

	traceCommit struct {
		SHA     string `json:"sha"`
		Message []byte `json:"message"`
	}

	traceRead struct {
		Side    string `json:"side"`
		Path    []byte `json:"path"`
		Found   bool   `json:"found"`
		Content []byte `json:"content"`
	}

	traceFindings struct {
		Verdict  string         `json:"verdict"`
		Findings []traceFinding `json:"findings"`
	}

	// traceScanners is what the scanners reported. Replay runs no scanner, so
	// this is the only record of their results.
	traceScanners struct {
		Degraded bool           `json:"degraded"`
		Skipped  bool           `json:"skipped"`
		Findings []traceFinding `json:"findings"`
		Notes    []string       `json:"notes"`
		// Withheld lists, masked and sorted, the paths whose content the trace
		// replaced with a placeholder.
		Withheld [][]byte `json:"withheld"`
	}

	traceFinding struct {
		RuleID    string   `json:"rule_id"`
		Severity  string   `json:"severity"`
		Path      []byte   `json:"path"`
		Line      int      `json:"line"`
		Message   []byte   `json:"message"`
		Evidence  []byte   `json:"evidence"`
		Reviewers [][]byte `json:"reviewers"`
	}
)

// traceBytes is the one place the trace takes PR text out of Untrusted. The
// bytes go only into base64 fields of the trace files, never to a terminal or
// a log, and replay needs them byte-exact to rebuild the run.
func traceBytes(u review.Untrusted) []byte {
	return []byte(u.Raw())
}

// readLog records what the rules read from both trees, so replay serves the
// same answers without git.
type readLog struct {
	mu    sync.Mutex
	seen  map[string]bool
	reads []traceRead
}

func newReadLog() *readLog {
	return &readLog{mu: sync.Mutex{}, seen: map[string]bool{}, reads: nil}
}

// recordingTree wraps a tree and logs each path's first answer. Later calls
// for the same path get the same answer from the tree's cache, so logging
// them again would only grow the trace.
type recordingTree struct {
	side string
	tree rules.Tree
	log  *readLog
}

func (r recordingTree) File(p review.Untrusted) (review.Untrusted, bool) {
	content, found := r.tree.File(p)

	path := traceBytes(p)
	key := r.side + "\x00" + string(path)

	r.log.mu.Lock()
	defer r.log.mu.Unlock()

	if !r.log.seen[key] {
		r.log.seen[key] = true
		r.log.reads = append(r.log.reads, traceRead{
			Side: r.side, Path: path, Found: found, Content: traceBytes(content),
		})
	}

	return content, found
}

// trace is everything written to a trace directory.
type trace struct {
	meta     traceMeta
	diff     []byte
	commits  []changeset.Commit
	reads    []traceRead
	secrets  []review.Untrusted
	scanned  scanners.Report
	findings []review.Finding
	// suppressed are the findings the base's suppressions removed. They are
	// not written: replay derives them from the same reads.
	suppressed []suppress.Suppressed
	outcome    decide.Outcome
	// pack is what the pack is built from, less the pull request's text. It
	// is not part of the trace.
	pack pack.Input
}

// prepareTraceDir creates dir, or accepts it when it exists and is empty. It
// runs before the scan, so a bad --trace fails fast instead of after the
// work. It reports whether it made dir, so a scan that fails can remove it.
func prepareTraceDir(dir string) (bool, error) {
	err := os.Mkdir(dir, 0o700)
	if err == nil {
		return true, nil
	}

	if !errors.Is(err, fs.ErrExist) {
		return false, fmt.Errorf("trace: %w", pathless(err))
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		return false, fmt.Errorf("trace: %w", pathless(err))
	}

	if len(entries) > 0 {
		return false, ErrTraceDir
	}

	return false, nil
}

// write puts the trace in dir, which prepareTraceDir has checked. os.Root
// keeps every write inside dir even if a symlink appears there meanwhile, and
// O_EXCL refuses to overwrite a file that appeared.
func (t trace) write(dir string) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("trace: %w", pathless(err))
	}
	defer func() { _ = root.Close() }()

	mask := func(u review.Untrusted) []byte { return traceBytes(scanners.MaskLines(u, t.secrets)) }
	maskBytes := func(b []byte) []byte {
		if b == nil {
			return nil
		}

		return mask(review.NewUntrusted(string(b)))
	}

	withheld := make(map[string]bool, len(t.scanned.Withheld))
	for _, w := range t.scanned.Withheld {
		withheld[string(traceBytes(w))] = true
	}

	diff, err := withholdDiff(t.diff, withheld)
	if err != nil {
		return err
	}

	commits := traceCommits(t.commits, mask, withheld)

	// Scan masked the findings already; masking them again nested the
	// placeholders (review round 4).
	findings := traceFindings{Verdict: t.outcome.String(), Findings: make([]traceFinding, 0, len(t.findings))}
	for _, f := range t.findings {
		findings.Findings = append(findings.Findings, encodeFinding(f, traceBytes))
	}

	notes := t.scanned.Notes
	if notes == nil {
		notes = []string{}
	}

	scanned := traceScanners{
		Degraded: t.scanned.Degraded,
		Skipped:  t.scanned.Skipped,
		Findings: make([]traceFinding, 0, len(t.scanned.Findings)),
		Notes:    notes,
		Withheld: maskedPaths(t.scanned.Withheld, mask),
	}
	for _, f := range t.scanned.Findings {
		scanned.Findings = append(scanned.Findings, encodeFinding(f, traceBytes))
	}

	reads := traceReads(t.reads, maskBytes, withheld)

	files := []struct {
		name string
		v    any
	}{
		{name: fileMeta, v: t.meta},
		{name: fileCommits, v: commits},
		{name: fileReads, v: reads},
		{name: fileFindings, v: findings},
		{name: fileScanners, v: scanned},
	}

	if err := writeFile(root, fileDiff, maskBytes(diff)); err != nil {
		return err
	}

	for _, f := range files {
		data, err := json.MarshalIndent(f.v, "", "  ")
		if err != nil {
			return fmt.Errorf("trace: %w", err)
		}

		if err := writeFile(root, f.name, append(data, '\n')); err != nil {
			return err
		}
	}

	return nil
}

// traceCommits masks each commit message, or holds a placeholder for one the
// scanners could not read.
func traceCommits(commits []changeset.Commit, mask func(review.Untrusted) []byte, withheld map[string]bool) []traceCommit {
	out := make([]traceCommit, 0, len(commits))
	for _, c := range commits {
		message := mask(c.Message)
		if withheld[changeset.PathCommitPrefix+c.SHA] {
			message = []byte(scanners.WithheldText)
		}

		out = append(out, traceCommit{SHA: c.SHA, Message: message})
	}

	return out
}

// traceReads masks each read, and holds a placeholder for the content of a
// file the scanners could not read.
func traceReads(reads []traceRead, maskBytes func([]byte) []byte, withheld map[string]bool) []traceRead {
	out := make([]traceRead, 0, len(reads))
	for _, r := range reads {
		content := maskBytes(r.Content)
		if r.Found && withheld[string(r.Path)] {
			content = []byte(scanners.WithheldText)
		}

		out = append(out, traceRead{Side: r.Side, Path: maskBytes(r.Path), Found: r.Found, Content: content})
	}

	return out
}

// maskedPaths masks the withheld paths and sorts them again, since masking can
// change their order or make two the same.
func maskedPaths(paths []review.Untrusted, mask func(review.Untrusted) []byte) [][]byte {
	out := make([][]byte, 0, len(paths))
	for _, p := range paths {
		out = append(out, mask(p))
	}

	slices.SortFunc(out, bytes.Compare)

	return slices.CompactFunc(out, bytes.Equal)
}

// diffHeader starts each file's section of a git diff. No other line of the
// section can start with it: a hunk line starts with a space, "+", "-" or a
// backslash.
const diffHeader = "diff --git "

// withholdDiff replaces the hunks of every withheld file with git's marker for
// a binary file, which changeset.Parse reads as a file with no text lines. The
// header lines stay, so the file keeps its paths, modes and status. Each
// section is matched to its parsed file by position; if the counts differ, no
// section can be trusted to be the file it seems, so the trace is not written.
func withholdDiff(diff []byte, withheld map[string]bool) ([]byte, error) {
	if len(withheld) == 0 {
		return diff, nil
	}

	parsed, err := changeset.Parse(bytes.NewReader(diff))
	if err != nil {
		return nil, fmt.Errorf("trace: %w", err)
	}

	sections := splitSections(diff)
	if len(sections) != len(parsed.Files) || (len(diff) > 0 && !bytes.HasPrefix(diff, []byte(diffHeader))) {
		return nil, errTraceWithhold
	}

	var out bytes.Buffer

	for i, section := range sections {
		f := parsed.Files[i]
		if !withheld[string(traceBytes(f.OldPath))] && !withheld[string(traceBytes(f.NewPath))] {
			out.Write(section)

			continue
		}

		out.Write(sectionHeader(section))
		out.WriteString("Binary files differ\n")
	}

	return out.Bytes(), nil
}

// errTraceWithhold means the diff could not be split into one section per file.
var errTraceWithhold = errors.New("trace: cannot withhold an unscanned file from the diff")

// splitSections cuts a diff before each line that starts a file's section.
func splitSections(diff []byte) [][]byte {
	var sections [][]byte

	start := 0

	for i := 0; i < len(diff); {
		end := bytes.IndexByte(diff[i:], '\n')
		next := len(diff)

		if end >= 0 {
			next = i + end + 1
		}

		if i > start && bytes.HasPrefix(diff[i:], []byte(diffHeader)) {
			sections = append(sections, diff[start:i])
			start = i
		}

		i = next
	}

	if start < len(diff) {
		sections = append(sections, diff[start:])
	}

	return sections
}

// sectionHeader is a section up to its first hunk or binary marker.
func sectionHeader(section []byte) []byte {
	for i := 0; i < len(section); {
		end := bytes.IndexByte(section[i:], '\n')
		next := len(section)

		if end >= 0 {
			next = i + end + 1
		}

		line := section[i:next]
		if i > 0 && (bytes.HasPrefix(line, []byte("@@")) || bytes.HasPrefix(line, []byte("Binary files ")) ||
			bytes.HasPrefix(line, []byte("GIT binary patch"))) {
			return section[:i]
		}

		i = next
	}

	return section
}

// encodeFinding writes a finding with the change's text passed through mask.
func encodeFinding(f review.Finding, mask func(review.Untrusted) []byte) traceFinding {
	reviewers := make([][]byte, 0, len(f.Reviewers))
	for _, r := range f.Reviewers {
		reviewers = append(reviewers, []byte(r))
	}

	return traceFinding{
		RuleID:    f.RuleID,
		Severity:  f.Severity.String(),
		Path:      mask(f.Path),
		Line:      f.Line,
		Message:   []byte(f.Message),
		Evidence:  mask(f.Evidence),
		Reviewers: reviewers,
	}
}

func writeFile(root *os.Root, name string, data []byte) error {
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("trace: %w", pathless(err))
	}

	if _, err := f.Write(data); err != nil {
		_ = f.Close()

		return fmt.Errorf("trace: %w", pathless(err))
	}

	if err := f.Close(); err != nil {
		return fmt.Errorf("trace: %w", pathless(err))
	}

	return nil
}

// pathless drops the path an fs error carries. Error text reaches the
// terminal, and while the trace path is the user's own, keeping every error
// fixed text is simpler to check than reasoning about each one.
func pathless(err error) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}

	return err
}

// traceSuppressions encodes the config's suppressions for meta.json. None is
// an empty list, never null, which replay refuses.
func traceSuppressions(entries []suppress.Entry) *[]traceSuppression {
	out := make([]traceSuppression, 0, len(entries))
	for _, e := range entries {
		out = append(out, traceSuppression{Rule: e.Rule, Path: []byte(e.Path), Reason: []byte(e.Reason)})
	}

	return &out
}

// decodeSuppressions reads them back and holds them to the config's checks,
// as the trace comes from another job (T4).
func decodeSuppressions(raw *[]traceSuppression) ([]suppress.Entry, error) {
	if raw == nil {
		return nil, ErrTraceMalformed
	}

	entries := make([]suppress.Entry, 0, len(*raw))
	for _, t := range *raw {
		entries = append(entries, suppress.Entry{Rule: t.Rule, Path: string(t.Path), Reason: string(t.Reason)})
	}

	if err := suppress.Validate(entries); err != nil {
		return nil, ErrTraceMalformed
	}

	return entries, nil
}

// traceAllowRemoteMCP encodes the config's allowlist for meta.json. None is
// an empty list, never null, which replay refuses.
func traceAllowRemoteMCP(hosts []string) *[]string {
	out := make([]string, 0, len(hosts))
	out = append(out, hosts...)

	return &out
}

// decodeAllowRemoteMCP reads it back and holds it to the config's checks:
// at most config.MaxHosts distinct hosts that config.ValidHost accepts (T4).
func decodeAllowRemoteMCP(raw *[]string) ([]string, error) {
	if raw == nil || len(*raw) > config.MaxHosts {
		return nil, ErrTraceMalformed
	}

	hosts := make([]string, 0, len(*raw))
	for _, h := range *raw {
		if !config.ValidHost(h) || slices.Contains(hosts, h) {
			return nil, ErrTraceMalformed
		}

		hosts = append(hosts, h)
	}

	return hosts, nil
}
