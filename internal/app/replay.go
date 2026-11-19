package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"

	"github.com/MarselOtska/cerberus/internal/changeset"
	"github.com/MarselOtska/cerberus/internal/decide"
	"github.com/MarselOtska/cerberus/internal/gitrepo"
	"github.com/MarselOtska/cerberus/internal/review"
	"github.com/MarselOtska/cerberus/internal/rules"
	"github.com/MarselOtska/cerberus/internal/scanners"
)

// maxTraceBytes bounds what Replay reads from a trace directory in total. A
// trace comes from a bug report, so it is untrusted input (T4). A scan within
// its own caps can write more than this, since two full trees in base64 alone
// can pass it; Replay fails closed on such a trace with ErrTraceTooLarge
// rather than read it.
const maxTraceBytes = 300 << 20

// The errors Replay returns for a trace it will not run. Their text is fixed
// and names at most a trace file, whose names are fixed too.
var (
	// ErrTraceMalformed means a trace file is not what Scan writes.
	ErrTraceMalformed = errors.New("malformed trace")
	// ErrTraceFormat means meta.json has a format version Replay does not
	// know.
	ErrTraceFormat = errors.New("unsupported trace format")
	// ErrTraceTooLarge means the trace exceeds a size cap.
	ErrTraceTooLarge = errors.New("trace exceeds a size cap")
	// ErrTraceFile means a trace file is not a regular file.
	ErrTraceFile = errors.New("trace file is not a regular file")
)

// replayInput is a decoded trace, ready to evaluate.
type replayInput struct {
	in     rules.Input
	failOn review.Severity
}

// Replay re-runs the rules over a trace directory written by Scan, without
// git, and reports like Scan. For the same trace the output is the same as
// the scan's. findings.json is not read: the point is to run the rules
// again, not to repeat what they said. The scanners are the exception: they
// do not run on replay, so their results come from scanners.json.
func Replay(ctx context.Context, dir string, stdout io.Writer) (decide.Outcome, error) {
	files, err := readTrace(dir)
	if err != nil {
		return 0, err
	}

	ri, err := decodeTrace(files[fileMeta], files[fileDiff], files[fileCommits], files[fileReads])
	if err != nil {
		return 0, fmt.Errorf("replay: %w", err)
	}

	if err := ctx.Err(); err != nil {
		return 0, fmt.Errorf("replay: %w", err)
	}

	scanned, err := decodeScanners(files[fileScanners])
	if err != nil {
		return 0, fmt.Errorf("replay: %s: %w", fileScanners, err)
	}

	findings, outcome := evaluate(ri.in, scanned.Findings, ri.failOn)

	if err := report(stdout, findings, outcome, scanned); err != nil {
		return 0, err
	}

	return outcome, nil
}

// readTrace reads the five files Replay needs, within one budget. os.Root
// refuses a symlink that leaves dir, and a FIFO or device is refused before
// it is read: opening with O_NONBLOCK keeps a FIFO from blocking the open.
func readTrace(dir string) (map[string][]byte, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("replay: %w", pathless(err))
	}
	defer func() { _ = root.Close() }()

	files := map[string][]byte{}
	budget := int64(maxTraceBytes)

	for _, name := range []string{fileMeta, fileDiff, fileCommits, fileReads, fileScanners} {
		data, err := readTraceFile(root, name, budget)
		if err != nil {
			return nil, fmt.Errorf("replay: %s: %w", name, err)
		}

		budget -= int64(len(data))
		files[name] = data
	}

	return files, nil
}

func readTraceFile(root *os.Root, name string, budget int64) ([]byte, error) {
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, pathless(err)
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return nil, pathless(err)
	}

	if !info.Mode().IsRegular() {
		return nil, ErrTraceFile
	}

	data, err := io.ReadAll(io.LimitReader(f, budget+1))
	if err != nil {
		return nil, pathless(err)
	}

	if int64(len(data)) > budget {
		return nil, ErrTraceTooLarge
	}

	return data, nil
}

// decodeTrace checks a trace against the same caps a scan runs under and
// rebuilds the rules' input from it. It is pure, for the fuzzer.
func decodeTrace(metaJSON, diff, commitsJSON, readsJSON []byte) (replayInput, error) {
	var meta traceMeta
	if err := strictJSON(metaJSON, &meta); err != nil {
		return replayInput{}, fmt.Errorf("%s: %w", fileMeta, err)
	}

	if meta.Format != traceFormat {
		return replayInput{}, fmt.Errorf("%s: %w", fileMeta, ErrTraceFormat)
	}

	failOn, err := ParseFailOn(meta.FailOn)
	if err != nil || !gitrepo.ValidOID(meta.Base) || !gitrepo.ValidOID(meta.Head) {
		return replayInput{}, fmt.Errorf("%s: %w", fileMeta, ErrTraceMalformed)
	}

	texts, err := decodeCommits(commitsJSON)
	if err != nil {
		return replayInput{}, fmt.Errorf("%s: %w", fileCommits, err)
	}

	base, head, err := decodeReads(readsJSON)
	if err != nil {
		return replayInput{}, fmt.Errorf("%s: %w", fileReads, err)
	}

	if len(diff) > gitrepo.MaxDiffBytes {
		return replayInput{}, fmt.Errorf("%s: %w", fileDiff, ErrTraceTooLarge)
	}

	parsed, err := changeset.Parse(bytes.NewReader(diff))
	if err != nil {
		return replayInput{}, fmt.Errorf("%s: %w", fileDiff, err)
	}

	in := rules.Input{Diff: parsed, Text: texts, Base: base, Head: head, Fork: meta.Fork}

	return replayInput{in: in, failOn: failOn}, nil
}

// decodeScanners rebuilds the scanners' results from a trace, which is
// untrusted (T4). Rule IDs and messages are printed as trusted text, so the
// trace must hold exactly what the scanner adapters produce. Scan writes every
// key, so a missing or null one is a forgery: read as empty, it would say the
// scanners ran and found nothing.
func decodeScanners(data []byte) (scanners.Report, error) {
	var raw struct {
		Degraded *bool           `json:"degraded"`
		Skipped  *bool           `json:"skipped"`
		Findings *[]traceFinding `json:"findings"`
	}

	if err := strictJSON(data, &raw); err != nil {
		return scanners.Report{}, err
	}

	if raw.Degraded == nil || raw.Skipped == nil || raw.Findings == nil {
		return scanners.Report{}, ErrTraceMalformed
	}

	// Scanners that did not run found nothing, in any isolation.
	if *raw.Skipped && (*raw.Degraded || len(*raw.Findings) != 0) {
		return scanners.Report{}, ErrTraceMalformed
	}

	findings := make([]review.Finding, 0, len(*raw.Findings))

	for _, f := range *raw.Findings {
		finding, err := decodeScannerFinding(f)
		if err != nil {
			return scanners.Report{}, err
		}

		findings = append(findings, finding)
	}

	return scanners.Report{Findings: findings, Degraded: *raw.Degraded, Skipped: *raw.Skipped}, nil
}

// decodeScannerFinding accepts only a finding the adapters could have produced.
func decodeScannerFinding(f traceFinding) (review.Finding, error) {
	severity, err := ParseFailOn(f.Severity)
	message := scanners.Message(f.RuleID)

	if err != nil || message == "" || string(f.Message) != message || len(f.Reviewers) != 0 ||
		!scanners.ValidFinding(f.RuleID, string(f.Path), f.Line, severity) {
		return review.Finding{}, ErrTraceMalformed
	}

	return review.Finding{
		RuleID:    f.RuleID,
		Severity:  severity,
		Path:      review.NewUntrusted(string(f.Path)),
		Line:      f.Line,
		Message:   message,
		Evidence:  review.NewUntrusted(string(f.Evidence)),
		Reviewers: nil,
	}, nil
}

func decodeCommits(data []byte) ([]changeset.Text, error) {
	var raw []traceCommit
	if err := strictJSON(data, &raw); err != nil {
		return nil, err
	}

	if len(raw) > gitrepo.MaxCommits {
		return nil, ErrTraceTooLarge
	}

	commits := make([]changeset.Commit, 0, len(raw))
	total := 0

	for _, c := range raw {
		total += len(c.Message)
		if total > gitrepo.MaxMessageBytes {
			return nil, ErrTraceTooLarge
		}

		commits = append(commits, changeset.Commit{SHA: c.SHA, Message: review.NewUntrusted(string(c.Message))})
	}

	texts, err := commitTexts(commits)
	if err != nil {
		return nil, ErrTraceMalformed
	}

	return texts, nil
}

// decodeReads rebuilds both trees. A path the scan never read is not found
// on replay, which is what the scan's tree would have said had it been asked
// only the same questions.
func decodeReads(data []byte) (rules.MapTree, rules.MapTree, error) {
	var raw []traceRead
	if err := strictJSON(data, &raw); err != nil {
		return nil, nil, err
	}

	s := readSet{
		seen:   map[string]answer{},
		trees:  map[string]rules.MapTree{sideBase: {}, sideHead: {}},
		totals: map[string]int{},
	}

	for _, r := range raw {
		if err := s.add(r); err != nil {
			return nil, nil, err
		}
	}

	return s.trees[sideBase], s.trees[sideHead], nil
}

// answer is what a tree said for one path.
type answer struct {
	found   bool
	content string
}

// readSet holds the decoded reads under the caps a scan's trees enforce.
type readSet struct {
	seen   map[string]answer
	trees  map[string]rules.MapTree
	totals map[string]int
}

func (s *readSet) add(r traceRead) error {
	tree, ok := s.trees[r.Side]
	if !ok || (!r.Found && len(r.Content) > 0) {
		return ErrTraceMalformed
	}

	if len(r.Content) > gitrepo.MaxBlobBytes {
		return ErrTraceTooLarge
	}

	a := answer{found: r.Found, content: string(r.Content)}
	key := r.Side + "\x00" + string(r.Path)

	// Scan logs each path once; a repeat that agrees is harmless, one that
	// disagrees has no single answer to replay.
	if prev, dup := s.seen[key]; dup {
		if prev != a {
			return ErrTraceMalformed
		}

		return nil
	}

	s.seen[key] = a

	s.totals[r.Side] += len(r.Content)
	if s.totals[r.Side] > gitrepo.MaxTreeBytes {
		return ErrTraceTooLarge
	}

	if r.Found {
		tree[string(r.Path)] = a.content
	}

	return nil
}

// strictJSON decodes exactly one JSON value with no unknown fields and
// nothing after it. The decoder's error quotes the input, so it is dropped.
func strictJSON(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()

	if err := dec.Decode(v); err != nil {
		return ErrTraceMalformed
	}

	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return ErrTraceMalformed
	}

	return nil
}
