package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/MarselOtska/cerberus/internal/changeset"
	"github.com/MarselOtska/cerberus/internal/config"
	"github.com/MarselOtska/cerberus/internal/decide"
	"github.com/MarselOtska/cerberus/internal/gitrepo"
	"github.com/MarselOtska/cerberus/internal/review"
	"github.com/MarselOtska/cerberus/internal/rules"
	"github.com/MarselOtska/cerberus/internal/scanners"
	"github.com/MarselOtska/cerberus/internal/suppress"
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
	// ErrTraceDiverged means the rules, run again, did not find what
	// findings.json says the scan found.
	ErrTraceDiverged = errors.New("replay diverged from the scan's findings")
)

// replayInput is a decoded trace, ready to evaluate.
type replayInput struct {
	in     rules.Input
	failOn review.Severity
	// suppressions are the base config's, as the scan applied them.
	suppressions []suppress.Entry
	// head is the commit the scan reviewed, which the poster binds to the
	// pull request's head before it writes (T4).
	head string
	// base is the commit the scan diffed against.
	base string
}

// verified is a trace that passed every check of verifyTrace.
type verified struct {
	findings []review.Finding
	// suppressed are the findings a base-branch suppression removed.
	suppressed []suppress.Suppressed
	outcome    decide.Outcome
	scanned    scanners.Report
	// owners is the base branch's CODEOWNERS lookup, from the trace's reads.
	owners func(review.Untrusted) []string
	// model are the model findings Report added, the tail of findings.
	model []review.Finding
	head  string
	// base and changed bind the model's pack to this trace: its base commit
	// and the paths its diff changes.
	base    string
	changed []review.Untrusted
	// fork is what the scan recorded; the poster checks it against the
	// pull request.
	fork bool
	// failOn is the threshold the scan decided with.
	failOn review.Severity
	// modelMissing is true when the model review was expected but Report
	// has no result of it: a review re-run, or a Reason job that did not run.
	modelMissing bool
	// notes are Report's fixed sentences about the model review, for the
	// summary and the check run; Replay leaves them empty.
	notes []string
}

// Replay re-runs the rules over a trace directory written by Scan, without
// git, and reports like Scan. For the same trace the output is the same as
// the scan's. The scanners do not run on replay, so their results come from
// scanners.json. The findings are the rules' own, run again, and must equal
// those in findings.json, or Replay fails with ErrTraceDiverged before it
// prints anything. A path the trace withheld is the exception: the rules read
// a placeholder there, so findings about it may differ. Each withheld path has
// a High gitleaks/not-scanned finding, which fixes the verdict, so the verdict
// is always compared.
func Replay(ctx context.Context, dir string, stdout io.Writer) (decide.Outcome, error) {
	v, err := verifyTrace(ctx, dir)
	if err != nil {
		return 0, err
	}

	if err := report(stdout, v.findings, v.outcome, v.scanned, suppressedNote(len(v.suppressed))...); err != nil {
		return 0, err
	}

	return v.outcome, nil
}

// verifyTrace is everything Replay checks before it prints: the strict decode
// under the size caps, the rules run again, and the comparison with
// findings.json. Report calls it too, so an artifact from another job is held
// to exactly what a replay holds it to (T4). Its errors keep the "replay:"
// prefix, as the check they name is the replay.
func verifyTrace(ctx context.Context, dir string) (verified, error) {
	files, err := readTrace(dir)
	if err != nil {
		return verified{}, err
	}

	ri, err := decodeTrace(files[fileMeta], files[fileDiff], files[fileCommits], files[fileReads])
	if err != nil {
		return verified{}, fmt.Errorf("replay: %w", err)
	}

	if err := ctx.Err(); err != nil {
		return verified{}, fmt.Errorf("replay: %w", err)
	}

	scanned, err := decodeScanners(files[fileScanners])
	if err != nil {
		return verified{}, fmt.Errorf("replay: %s: %w", fileScanners, err)
	}

	if err := checkWithheld(ri.in, scanned.Withheld); err != nil {
		return verified{}, fmt.Errorf("replay: %s: %w", fileScanners, err)
	}

	ev := evaluate(ri.in, scanned.Findings, ri.failOn, ri.suppressions, scanned.Withheld)
	findings, outcome := ev.findings, ev.outcome
	scanners.WithholdEvidence(findings, scanned.Withheld)
	// No suppression applies on a withheld path, so the suppressed findings
	// have no evidence to withhold.

	if err := checkFindings(files[fileFindings], findings, outcome, scanned.Withheld); err != nil {
		return verified{}, fmt.Errorf("replay: %s: %w", fileFindings, err)
	}

	changed := make([]review.Untrusted, 0, len(ri.in.Diff.Files))
	for _, f := range ri.in.Diff.Files {
		changed = append(changed, f.Path())
	}

	return verified{
		findings: findings, suppressed: ev.suppressed, outcome: outcome, owners: ev.owners, model: nil, scanned: scanned, head: ri.head, base: ri.base, changed: changed,
		fork: ri.in.Fork, failOn: ri.failOn, notes: nil,
	}, nil
}

// readTrace reads the six files Replay needs, within one budget. os.Root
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

	for _, name := range []string{fileMeta, fileDiff, fileCommits, fileReads, fileScanners, fileFindings} {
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

	failOn, err := config.ParseFailOn(meta.FailOn)
	if err != nil || !gitrepo.ValidOID(meta.Base) || !gitrepo.ValidOID(meta.Head) {
		return replayInput{}, fmt.Errorf("%s: %w", fileMeta, ErrTraceMalformed)
	}

	sup, err := decodeSuppressions(meta.Suppressions)
	if err != nil {
		return replayInput{}, fmt.Errorf("%s: %w", fileMeta, err)
	}

	allow, err := decodeAllowRemoteMCP(meta.AllowRemoteMCP)
	if err != nil {
		return replayInput{}, fmt.Errorf("%s: %w", fileMeta, err)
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

	in := rules.Input{Diff: parsed, Text: texts, Base: base, Head: head, Fork: meta.Fork, AllowRemoteMCP: allow}

	return replayInput{in: in, failOn: failOn, suppressions: sup, head: meta.Head, base: meta.Base}, nil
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
		Notes    *[]string       `json:"notes"`
		Withheld *[][]byte       `json:"withheld"`
	}

	if err := strictJSON(data, &raw); err != nil {
		return scanners.Report{}, err
	}

	if raw.Degraded == nil || raw.Skipped == nil || raw.Findings == nil || raw.Notes == nil || raw.Withheld == nil {
		return scanners.Report{}, ErrTraceMalformed
	}

	// Scanners that did not run found nothing, noted nothing and withheld
	// nothing, in any isolation.
	if *raw.Skipped && (*raw.Degraded || len(*raw.Findings) != 0 || len(*raw.Notes) != 0 || len(*raw.Withheld) != 0) {
		return scanners.Report{}, ErrTraceMalformed
	}

	withheld, err := decodeWithheld(*raw.Withheld)
	if err != nil {
		return scanners.Report{}, err
	}

	notes := *raw.Notes
	if !validNotes(notes) {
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

	if !matchesNotScanned(withheld, findings) {
		return scanners.Report{}, ErrTraceMalformed
	}

	return scanners.Report{
		Findings: findings, Degraded: *raw.Degraded, Skipped: *raw.Skipped, Secrets: nil, Notes: notes,
		Withheld: withheld,
	}, nil
}

// validNotes reports whether notes are the adapters' own sentences, in the
// sorted order without repeats that Run writes them in. A note is printed as
// trusted text.
func validNotes(notes []string) bool {
	for i, n := range notes {
		if !scanners.ValidNote(n) || (i > 0 && notes[i-1] >= n) {
			return false
		}
	}

	return true
}

// matchesNotScanned reports whether the withheld paths are exactly the paths
// of the gitleaks/not-scanned findings, as Scan writes them. The list comes
// from the trace, so without this a forged one could withhold any path and
// turn off the comparison of its findings (review round 2).
func matchesNotScanned(withheld []review.Untrusted, findings []review.Finding) bool {
	var paths []string

	for _, f := range findings {
		if f.RuleID == scanners.RuleNotScanned {
			paths = append(paths, string(traceBytes(f.Path)))
		}
	}

	slices.Sort(paths)
	paths = slices.Compact(paths)

	if len(paths) != len(withheld) {
		return false
	}

	for i, w := range withheld {
		if string(traceBytes(w)) != paths[i] {
			return false
		}
	}

	return true
}

// checkWithheld refuses a withheld path the trace does not have: Scan withholds
// only a file of the diff, on either side, or a text of the pull request.
func checkWithheld(in rules.Input, withheld []review.Untrusted) error {
	have := map[string]bool{}

	for _, f := range in.Diff.Files {
		have[string(traceBytes(f.OldPath))] = true
		have[string(traceBytes(f.NewPath))] = true
	}

	for _, t := range in.Text {
		have[t.Path] = true
	}

	delete(have, "")

	for _, w := range withheld {
		if !have[string(traceBytes(w))] {
			return ErrTraceMalformed
		}
	}

	return nil
}

// decodeWithheld accepts paths a scan could name, sorted without repeats as
// write leaves them.
func decodeWithheld(raw [][]byte) ([]review.Untrusted, error) {
	out := make([]review.Untrusted, 0, len(raw))

	for i, p := range raw {
		if !scanners.ValidPath(string(p)) || (i > 0 && bytes.Compare(raw[i-1], p) >= 0) {
			return nil, ErrTraceMalformed
		}

		out = append(out, review.NewUntrusted(string(p)))
	}

	return out, nil
}

// checkFindings compares the findings of the run with findings.json, in order,
// leaving out those about a withheld path, and the verdict, always.
func checkFindings(data []byte, findings []review.Finding, outcome decide.Outcome, withheld []review.Untrusted) error {
	var recorded traceFindings
	if err := strictJSON(data, &recorded); err != nil {
		return err
	}

	if recorded.Findings == nil {
		return ErrTraceMalformed
	}

	skip := make(map[string]bool, len(withheld))
	for _, w := range withheld {
		skip[string(traceBytes(w))] = true
	}

	want := make([]string, 0, len(recorded.Findings))
	for _, f := range recorded.Findings {
		if !skip[string(f.Path)] {
			want = append(want, findingKey(f))
		}
	}

	got := make([]string, 0, len(findings))
	for _, f := range findings {
		tf := encodeFinding(f, traceBytes)
		if !skip[string(tf.Path)] {
			got = append(got, findingKey(tf))
		}
	}

	if !slices.Equal(want, got) || recorded.Verdict != outcome.String() {
		return ErrTraceDiverged
	}

	return nil
}

// findingKey is one finding as a string that two findings share only when every
// field is equal: each field is prefixed with its length. A nil and an empty
// field are the same, as JSON may give either.
func findingKey(f traceFinding) string {
	fields := []string{f.RuleID, f.Severity, string(f.Path), strconv.Itoa(f.Line), string(f.Message), string(f.Evidence)}
	for _, r := range f.Reviewers {
		fields = append(fields, string(r))
	}

	var b strings.Builder
	for _, field := range fields {
		b.WriteString(strconv.Itoa(len(field)) + ":" + field)
	}

	return b.String()
}

// decodeScannerFinding accepts only a finding the adapters could have produced.
func decodeScannerFinding(f traceFinding) (review.Finding, error) {
	severity, err := config.ParseFailOn(f.Severity)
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

	s := newReadSet(gitrepo.MaxBlobBytes, gitrepo.MaxTreeBytes)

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
	seen    map[string]answer
	trees   map[string]rules.MapTree
	totals  map[string]int
	maxBlob int
	maxTree int
}

// newReadSet takes the caps as arguments so a test can prove the tree total
// with kilobytes: at the real 256 MiB the race detector ran CI out of memory.
func newReadSet(maxBlob, maxTree int) readSet {
	return readSet{
		seen:    map[string]answer{},
		trees:   map[string]rules.MapTree{sideBase: {}, sideHead: {}},
		totals:  map[string]int{},
		maxBlob: maxBlob,
		maxTree: maxTree,
	}
}

func (s *readSet) add(r traceRead) error {
	tree, ok := s.trees[r.Side]
	if !ok || (!r.Found && len(r.Content) > 0) {
		return ErrTraceMalformed
	}

	if len(r.Content) > s.maxBlob {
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
	if s.totals[r.Side] > s.maxTree {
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
