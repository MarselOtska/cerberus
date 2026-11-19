package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"sync"

	"github.com/MarselOtska/cerberus/internal/changeset"
	"github.com/MarselOtska/cerberus/internal/decide"
	"github.com/MarselOtska/cerberus/internal/review"
	"github.com/MarselOtska/cerberus/internal/rules"
	"github.com/MarselOtska/cerberus/internal/scanners"
)

// traceFormat is the version in meta.json. Replay rejects any other, so a
// change to the layout below must bump it.
const traceFormat = 3

// The trace's file names. They are fixed, never derived from the change.
// diff.patch is the one file that holds PR bytes unencoded: it is the raw
// diff, byte-exact because replay feeds it to changeset.Parse as the scan
// did, and nothing prints it. The JSON files base64-encode every string the
// change controls.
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
	scanned  scanners.Report
	findings []review.Finding
	outcome  decide.Outcome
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

	commits := make([]traceCommit, 0, len(t.commits))
	for _, c := range t.commits {
		commits = append(commits, traceCommit{SHA: c.SHA, Message: traceBytes(c.Message)})
	}

	findings := traceFindings{Verdict: t.outcome.String(), Findings: make([]traceFinding, 0, len(t.findings))}
	for _, f := range t.findings {
		findings.Findings = append(findings.Findings, encodeFinding(f))
	}

	scanned := traceScanners{
		Degraded: t.scanned.Degraded,
		Skipped:  t.scanned.Skipped,
		Findings: make([]traceFinding, 0, len(t.scanned.Findings)),
	}
	for _, f := range t.scanned.Findings {
		scanned.Findings = append(scanned.Findings, encodeFinding(f))
	}

	reads := t.reads
	if reads == nil {
		reads = []traceRead{}
	}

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

	if err := writeFile(root, fileDiff, t.diff); err != nil {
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

func encodeFinding(f review.Finding) traceFinding {
	reviewers := make([][]byte, 0, len(f.Reviewers))
	for _, r := range f.Reviewers {
		reviewers = append(reviewers, []byte(r))
	}

	return traceFinding{
		RuleID:    f.RuleID,
		Severity:  f.Severity.String(),
		Path:      traceBytes(f.Path),
		Line:      f.Line,
		Message:   []byte(f.Message),
		Evidence:  traceBytes(f.Evidence),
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
