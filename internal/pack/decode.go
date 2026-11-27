package pack

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"

	"github.com/MarselOtska/cerberus/internal/classify"
	"github.com/MarselOtska/cerberus/internal/review"
)

// MaxInput is the largest pack.json Decode reads. The default budget makes
// about 240 KB; the cap leaves room for JSON escapes and a larger budget.
const MaxInput = 2 << 20

// maxPath bounds a path, as git and every file system do.
const maxPath = 4096

// maxRuleLen bounds a rule ID; the longest Cerberus writes is a scanner's.
const maxRuleLen = 64

// ErrMalformed means the input is not a pack.json this version writes. It is
// fixed text: a pack holds pull request content, so no error quotes it.
var ErrMalformed = errors.New("pack: malformed pack.json")

// modelPattern is what a model name may be: it is sent to the API and
// written to model.json, so it is held to a small alphabet.
var modelPattern = regexp.MustCompile(`^claude-[a-z0-9.-]{1,60}$`)

// ValidModel reports whether s is a model name Cerberus sends.
func ValidModel(s string) bool {
	return modelPattern.MatchString(s)
}

// Decode reads pack.json strictly: one object, no unknown field, no trailing
// data, format 1, full SHAs, a valid model and every field in range. Anything
// else is ErrMalformed. The pull request's strings come back Untrusted.
func Decode(r io.Reader) (Pack, error) {
	data, err := io.ReadAll(io.LimitReader(r, MaxInput+1))
	if err != nil || len(data) > MaxInput || !bytes.HasPrefix(bytes.TrimSpace(data), []byte("{")) {
		return Pack{}, ErrMalformed
	}

	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()

	var w wirePack
	if err := dec.Decode(&w); err != nil {
		return Pack{}, ErrMalformed
	}

	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Pack{}, ErrMalformed
	}

	if !validHeader(w) {
		return Pack{}, ErrMalformed
	}

	return unwire(w)
}

func validHeader(w wirePack) bool {
	return w.Format != nil && *w.Format == Format && w.PR != nil &&
		IsSHA(w.BaseSHA) && IsSHA(w.HeadSHA) && ValidModel(w.Model) &&
		len(w.PR.Title) <= MaxTitle && len(w.PR.Body) <= MaxBody
}

func unwire(w wirePack) (Pack, error) {
	p := Pack{
		Format: Format, BaseSHA: w.BaseSHA, HeadSHA: w.HeadSHA, Model: w.Model, Partial: w.Partial,
		Omitted: make([]review.Untrusted, 0, len(w.Omitted)),
		Title:   review.NewUntrusted(w.PR.Title), Body: review.NewUntrusted(w.PR.Body),
		Files:    make([]File, 0, len(w.Files)),
		Findings: make([]Finding, 0, len(w.Findings)),
	}

	for _, o := range w.Omitted {
		if !validPath(o) {
			return Pack{}, ErrMalformed
		}

		p.Omitted = append(p.Omitted, review.NewUntrusted(o))
	}

	for _, f := range w.Files {
		if !validPath(f.Path) || !validCategory(f.Category) {
			return Pack{}, ErrMalformed
		}

		p.Files = append(p.Files, File{Path: review.NewUntrusted(f.Path), Category: f.Category, Diff: review.NewUntrusted(f.Diff)})
	}

	for _, f := range w.Findings {
		if !validRule(f.RuleID) || !validSeverity(f.Severity) || !validPath(f.Path) || f.Line < 0 || f.Line > 1<<30 {
			return Pack{}, ErrMalformed
		}

		p.Findings = append(p.Findings, Finding{RuleID: f.RuleID, Severity: f.Severity, Path: review.NewUntrusted(f.Path), Line: f.Line})
	}

	// A file left out is not also in the pack, or Partial would lie.
	if len(p.Omitted) > 0 && !p.Partial {
		return Pack{}, ErrMalformed
	}

	return p, nil
}

// IsSHA is a full SHA-1 object ID in lowercase hex, as GitHub sends it.
func IsSHA(s string) bool {
	if len(s) != 40 {
		return false
	}

	for i := range len(s) {
		if c := s[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}

	return true
}

func validPath(s string) bool {
	return s != "" && len(s) <= maxPath
}

func validCategory(s string) bool {
	switch classify.Kind(s) {
	case classify.KindAgentInstructions, classify.KindWorkflow, classify.KindMCPConfig,
		classify.KindManifest, classify.KindOther, classify.KindPRText:
		return true
	default:
		return false
	}
}

func validSeverity(s string) bool {
	switch s {
	case "low", "medium", "high", "critical":
		return true
	default:
		return false
	}
}

// validRule accepts the rule IDs Cerberus writes, such as AGT-001 and
// zizmor/template-injection. They reach the model as trusted text.
func validRule(s string) bool {
	if s == "" || len(s) > maxRuleLen {
		return false
	}

	for i := range len(s) {
		c := s[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '/' || c == '_' || c == '.'

		if !ok {
			return false
		}
	}

	return true
}
