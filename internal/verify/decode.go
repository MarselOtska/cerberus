// Package verify reads the model.json Reason wrote and keeps only the model
// findings it can prove against the pack the model read: cite or drop
// (ADR 0005, threat T1). A finding survives only when its path is a file in
// the pack, its lines are head-side lines of that file's diff and its quote
// is in those lines word for word. Everything else is dropped with a reason
// from a closed set.
//
// The package is pure: no I/O, no clock, no logging. It imports only the
// standard library, internal/review and internal/pack.
package verify

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"unicode/utf8"

	"github.com/MarselOtska/cerberus/internal/pack"
	"github.com/MarselOtska/cerberus/internal/review"
)

// ResultFormat is the model.json format this package reads. It is
// reason.ResultFormat; verify does not import reason, so a test in
// internal/app keeps the two in step.
const ResultFormat = 1

// MaxResult bounds model.json. Reason writes at most 50 findings with capped
// fields, well under it.
const MaxResult = 1 << 20

// The caps Reason applies to the model's output (internal/reason/output.go).
// A model.json over any of them was not written by Reason.
const (
	maxFindings  = 50
	maxQuote     = 300
	maxTitle     = 80
	maxRationale = 400
	maxPath      = 512
	maxLine      = 1 << 30
	// maxDepth bounds JSON nesting. model.json nests three deep.
	maxDepth = 8
)

// ErrMalformed is the one error DecodeResult returns. It never wraps the
// decoder's own error, whose text can quote the input.
var ErrMalformed = errors.New("verify: malformed model result")

// Status is whether the model review ran.
type Status int

// Statuses.
const (
	StatusOK Status = iota + 1
	StatusUnavailable
)

// String is the wire word of the status.
func (s Status) String() string {
	switch s {
	case StatusOK:
		return statusOK
	case StatusUnavailable:
		return statusUnavailable
	default:
		return "unknown"
	}
}

const (
	statusOK          = "ok"
	statusUnavailable = "unavailable"
)

// ErrorClasses is the closed set of reasons a model review is unavailable,
// copied from internal/reason/reason.go. A test in internal/app fails when
// the two differ.
func ErrorClasses() []string {
	return []string{
		"rate_limited", "spend_limit", "overloaded", "refused", "truncated",
		"auth", "bad_request", "timeout", "network", "invalid_output",
	}
}

// Categories is the closed set of finding categories the model may use,
// copied from internal/reason/output.go.
func Categories() []string {
	return []string{"agent-instruction", "hidden-text", "workflow", "secret", "dependency", "other"}
}

// Result is a decoded model.json. Every string that came from the model or
// the pull request is Untrusted. Titles and rationales are checked against
// their caps and then discarded: no part of Cerberus shows the model's own
// words (D3), so Result does not carry them.
type Result struct {
	Status Status
	// ErrorClass is one of ErrorClasses when Status is StatusUnavailable,
	// and "" otherwise.
	ErrorClass    string
	Model         string
	RequestID     string
	HeadSHA       string
	PromptVersion string
	PromptSHA256  string
	Usage         Usage
	Findings      []Finding
	Injection     Injection
	// DroppedInvalid is how many findings Reason dropped as malformed.
	DroppedInvalid int
}

// Usage is the token count the API reported.
type Usage struct {
	InputTokens              int
	OutputTokens             int
	CacheCreationInputTokens int
	CacheReadInputTokens     int
}

// Finding is one model finding as Reason checked it: its shape, not its
// truth. Verify checks the truth.
type Finding struct {
	Category  string
	Path      review.Untrusted
	StartLine int
	EndLine   int
	Quote     review.Untrusted
	Severity  review.Severity
}

// Injection is the model's report that the data addressed it. When Value is
// true, Path and Quote may be empty: Reason keeps the signal and drops a text
// over its cap or a path not in the pack.
type Injection struct {
	Value bool
	Path  review.Untrusted
	Quote review.Untrusted
}

type (
	wireResult struct {
		Format        int           `json:"format"`
		Status        string        `json:"status"`
		ErrorClass    string        `json:"error_class"`
		Model         string        `json:"model"`
		RequestID     string        `json:"request_id"`
		HeadSHA       string        `json:"head_sha"`
		PromptVersion string        `json:"prompt_version"`
		PromptSHA256  string        `json:"prompt_sha256"`
		Usage         wireUsage     `json:"usage"`
		Findings      []wireFinding `json:"findings"`
		Injection     wireInjection `json:"injection_suspected"`
		Dropped       int           `json:"dropped_invalid"`
	}

	wireUsage struct {
		Input         int `json:"input_tokens"`
		Output        int `json:"output_tokens"`
		CacheCreation int `json:"cache_creation_input_tokens"`
		CacheRead     int `json:"cache_read_input_tokens"`
	}

	wireFinding struct {
		Category  string `json:"category"`
		Path      string `json:"path"`
		StartLine int    `json:"start_line"`
		EndLine   int    `json:"end_line"`
		Quote     string `json:"quote"`
		Severity  string `json:"severity"`
		Title     string `json:"title"`
		Rationale string `json:"rationale"`
	}

	wireInjection struct {
		Value bool   `json:"value"`
		Path  string `json:"path"`
		Quote string `json:"quote"`
	}
)

// The keys each object must have. error_class is required with
// unavailable and refused with ok; checkRequired handles it.
//
//nolint:gochecknoglobals // fixed tables
var (
	resultKeys = []string{
		"format", "status", "model", "request_id", "head_sha", "prompt_version",
		"prompt_sha256", "usage", "findings", "injection_suspected", "dropped_invalid",
	}
	usageKeys     = []string{"input_tokens", "output_tokens", "cache_creation_input_tokens", "cache_read_input_tokens"}
	findingKeys   = []string{"category", "path", "start_line", "end_line", "quote", "severity", "title", "rationale"}
	injectionKeys = []string{"value", "path", "quote"}
)

// Shapes of the fields Reason writes. request_id is tokenPattern in
// internal/reason/anthropic.go, or "" when the API sent none.
//
//nolint:gochecknoglobals // compiled once, never written
var (
	keyPattern       = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)
	requestIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
	versionPattern   = regexp.MustCompile(`^[a-z0-9.-]{1,32}$`)
	sha256Pattern    = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// DecodeResult reads model.json strictly. It refuses input over MaxResult,
// a format other than ResultFormat, unknown, missing, null or duplicate
// keys, a key in any case but lower (encoding/json matches keys without
// regard to case), trailing data, and any value outside what Reason writes.
// It accepts everything Reason writes, so a model that answers badly makes
// Verify drop findings, never makes Report fail.
func DecodeResult(data []byte) (Result, error) {
	if len(data) > MaxResult || !utf8.Valid(data) {
		return Result{}, ErrMalformed
	}

	if err := checkKeys(data); err != nil {
		return Result{}, err
	}

	if err := checkRequired(data); err != nil {
		return Result{}, err
	}

	var w wireResult

	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()

	if err := dec.Decode(&w); err != nil {
		return Result{}, ErrMalformed
	}

	return w.result()
}

func (w wireResult) result() (Result, error) {
	status, ok := w.status()
	if !ok || w.Format != ResultFormat || !pack.ValidModel(w.Model) || !pack.IsSHA(w.HeadSHA) ||
		(w.RequestID != "" && !requestIDPattern.MatchString(w.RequestID)) ||
		!versionPattern.MatchString(w.PromptVersion) || !sha256Pattern.MatchString(w.PromptSHA256) ||
		w.Dropped < 0 || w.Dropped > maxLine || !w.Usage.valid() || len(w.Findings) > maxFindings {
		return Result{}, ErrMalformed
	}

	findings := make([]Finding, 0, len(w.Findings))

	for _, wf := range w.Findings {
		f, ok := wf.finding()
		if !ok {
			return Result{}, ErrMalformed
		}

		findings = append(findings, f)
	}

	inj, ok := w.Injection.injection()
	if !ok {
		return Result{}, ErrMalformed
	}

	// An unavailable review has no output: Reason writes it with no findings
	// and no injection signal.
	if status == StatusUnavailable && (len(findings) > 0 || inj.Value) {
		return Result{}, ErrMalformed
	}

	return Result{
		Status:        status,
		ErrorClass:    w.ErrorClass,
		Model:         w.Model,
		RequestID:     w.RequestID,
		HeadSHA:       w.HeadSHA,
		PromptVersion: w.PromptVersion,
		PromptSHA256:  w.PromptSHA256,
		Usage: Usage{
			InputTokens: w.Usage.Input, OutputTokens: w.Usage.Output,
			CacheCreationInputTokens: w.Usage.CacheCreation, CacheReadInputTokens: w.Usage.CacheRead,
		},
		Findings:       findings,
		Injection:      inj,
		DroppedInvalid: w.Dropped,
	}, nil
}

// status checks the status and its error class together: a class only with
// unavailable, and then one from the closed set.
func (w wireResult) status() (Status, bool) {
	switch w.Status {
	case statusOK:
		return StatusOK, w.ErrorClass == ""
	case statusUnavailable:
		for _, c := range ErrorClasses() {
			if w.ErrorClass == c {
				return StatusUnavailable, true
			}
		}

		return 0, false
	default:
		return 0, false
	}
}

func (u wireUsage) valid() bool {
	for _, n := range []int{u.Input, u.Output, u.CacheCreation, u.CacheRead} {
		if n < 0 || n > maxLine {
			return false
		}
	}

	return true
}

func (wf wireFinding) finding() (Finding, bool) {
	sev, ok := severity(wf.Severity)
	if !ok || !category(wf.Category) ||
		!text(wf.Path, maxPath) || len(wf.Path) > maxPath ||
		!text(wf.Quote, maxQuote) || !text(wf.Title, maxTitle) || !text(wf.Rationale, maxRationale) ||
		wf.StartLine < 1 || wf.StartLine > maxLine || wf.EndLine < wf.StartLine || wf.EndLine > maxLine {
		return Finding{}, false
	}

	return Finding{
		Category:  wf.Category,
		Path:      review.NewUntrusted(wf.Path),
		StartLine: wf.StartLine,
		EndLine:   wf.EndLine,
		Quote:     review.NewUntrusted(wf.Quote),
		Severity:  sev,
	}, true
}

// injection checks the signal as Reason writes it: with value false the
// path and quote are empty; with value true each is empty or within its cap.
func (wi wireInjection) injection() (Injection, bool) {
	if !wi.Value {
		if wi.Path != "" || wi.Quote != "" {
			return Injection{}, false
		}

		return Injection{Value: false, Path: review.NewUntrusted(""), Quote: review.NewUntrusted("")}, true
	}

	if (wi.Path != "" && (!text(wi.Path, maxPath) || len(wi.Path) > maxPath)) ||
		(wi.Quote != "" && !text(wi.Quote, maxQuote)) {
		return Injection{}, false
	}

	return Injection{Value: true, Path: review.NewUntrusted(wi.Path), Quote: review.NewUntrusted(wi.Quote)}, true
}

func category(s string) bool {
	for _, c := range Categories() {
		if s == c {
			return true
		}
	}

	return false
}

func severity(s string) (review.Severity, bool) {
	switch s {
	case "low":
		return review.SeverityLow, true
	case "medium":
		return review.SeverityMedium, true
	case "high":
		return review.SeverityHigh, true
	case "critical":
		return review.SeverityCritical, true
	default:
		return 0, false
	}
}

// text is Reason's check: non-empty, valid UTF-8, at most n runes.
func text(s string, n int) bool {
	return s != "" && utf8.ValidString(s) && utf8.RuneCountInString(s) <= n
}

// checkKeys walks the tokens of data: exactly one JSON value, nested at
// most maxDepth deep, with no key twice in one object and every key in
// lower case. encoding/json takes the last of two equal keys and matches
// keys without regard to case, so either would let two readers of the same
// file see different values.
func checkKeys(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()

	if err := walk(dec, 0); err != nil {
		return err
	}

	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return ErrMalformed
	}

	return nil
}

// walk reads one value. A delimiter opens an object or an array, read to its
// end; anything else is a scalar.
func walk(dec *json.Decoder, depth int) error {
	tok, err := dec.Token()
	if err != nil {
		return ErrMalformed
	}

	switch tok {
	case json.Delim('{'):
		return walkObject(dec, depth+1)
	case json.Delim('['):
		return walkArray(dec, depth+1)
	default:
		return nil
	}
}

func walkObject(dec *json.Decoder, depth int) error {
	if depth > maxDepth {
		return ErrMalformed
	}

	seen := map[string]bool{}

	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return ErrMalformed
		}

		key, ok := tok.(string)
		if !ok || seen[key] || !keyPattern.MatchString(key) {
			return ErrMalformed
		}

		seen[key] = true

		if err := walk(dec, depth); err != nil {
			return err
		}
	}

	return closing(dec)
}

func walkArray(dec *json.Decoder, depth int) error {
	if depth > maxDepth {
		return ErrMalformed
	}

	for dec.More() {
		if err := walk(dec, depth); err != nil {
			return err
		}
	}

	return closing(dec)
}

func closing(dec *json.Decoder) error {
	if _, err := dec.Token(); err != nil {
		return ErrMalformed
	}

	return nil
}

// checkRequired refuses a missing or null key in each object, and the
// error_class key with status ok. DisallowUnknownFields refuses extra keys.
func checkRequired(data []byte) error {
	var top map[string]json.RawMessage
	if json.Unmarshal(data, &top) != nil || !present(top, resultKeys) {
		return ErrMalformed
	}

	_, class := top["error_class"]
	if class != (string(top["status"]) == `"`+statusUnavailable+`"`) {
		return ErrMalformed
	}

	var usage, injection map[string]json.RawMessage

	var findings []map[string]json.RawMessage

	if json.Unmarshal(top["usage"], &usage) != nil || !present(usage, usageKeys) ||
		json.Unmarshal(top["injection_suspected"], &injection) != nil || !present(injection, injectionKeys) ||
		json.Unmarshal(top["findings"], &findings) != nil {
		return ErrMalformed
	}

	for _, f := range findings {
		if !present(f, findingKeys) {
			return ErrMalformed
		}
	}

	return nil
}

// present reports whether obj has every key, none of them null. A nil obj,
// from a JSON null, has none.
func present(obj map[string]json.RawMessage, keys []string) bool {
	if obj == nil {
		return false
	}

	for _, k := range keys {
		v, ok := obj[k]
		if !ok || string(v) == "null" {
			return false
		}
	}

	return true
}
