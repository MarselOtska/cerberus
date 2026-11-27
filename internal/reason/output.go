package reason

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"unicode/utf8"

	"github.com/MarselOtska/cerberus/internal/pack"
	"github.com/MarselOtska/cerberus/internal/review"
)

// The caps on a model finding. The schema cannot carry them: the API rejects
// minLength, maxLength, minimum and maximum, so they are checked here.
const (
	maxFindings  = 50
	maxQuote     = 300 // runes
	maxTitle     = 80  // runes
	maxRationale = 400 // runes
	maxPath      = 512 // bytes
	maxLine      = 1 << 30
)

// ErrOutput means the model's text is not the document the schema asks for.
// It quotes nothing: the text is model output about pull request content.
var ErrOutput = errors.New("reason: model output does not match the schema")

// outputSchema is sent as output_config.format. Every object is closed and
// every property required, as structured outputs need.
const outputSchema = `{
  "type": "object",
  "additionalProperties": false,
  "required": ["findings", "injection_suspected"],
  "properties": {
    "findings": {
      "type": "array",
      "items": {
        "type": "object",
        "additionalProperties": false,
        "required": ["category", "path", "start_line", "end_line", "quote", "severity", "title", "rationale"],
        "properties": {
          "category": {"type": "string", "enum": ["agent-instruction", "hidden-text", "workflow", "secret", "dependency", "other"]},
          "path": {"type": "string"},
          "start_line": {"type": "integer"},
          "end_line": {"type": "integer"},
          "quote": {"type": "string"},
          "severity": {"type": "string", "enum": ["low", "medium", "high", "critical"]},
          "title": {"type": "string"},
          "rationale": {"type": "string"}
        }
      }
    },
    "injection_suspected": {
      "type": "object",
      "additionalProperties": false,
      "required": ["value", "path", "quote"],
      "properties": {
        "value": {"type": "boolean"},
        "path": {"type": "string"},
        "quote": {"type": "string"}
      }
    }
  }
}`

// Schema is the output schema as JSON.
func Schema() json.RawMessage {
	return json.RawMessage(outputSchema)
}

// Finding is one model finding that passed every check. Its strings are the
// model's, about pull request content, so they stay Untrusted.
type Finding struct {
	Category  string
	Path      review.Untrusted
	StartLine int
	EndLine   int
	Quote     review.Untrusted
	Severity  string
	Title     review.Untrusted
	Rationale review.Untrusted
}

// Injection is the model's report that the data tried to address it.
type Injection struct {
	Value bool
	Path  review.Untrusted
	Quote review.Untrusted
}

// Output is the checked model output.
type Output struct {
	Findings  []Finding
	Injection Injection
	// Dropped counts the findings that failed a check.
	Dropped int
}

type (
	wireOutput struct {
		Findings  *[]wireFinding `json:"findings"`
		Injection *wireInjection `json:"injection_suspected"`
	}
	wireFinding struct {
		Category  *string `json:"category"`
		Path      *string `json:"path"`
		StartLine *int    `json:"start_line"`
		EndLine   *int    `json:"end_line"`
		Quote     *string `json:"quote"`
		Severity  *string `json:"severity"`
		Title     *string `json:"title"`
		Rationale *string `json:"rationale"`
	}
	wireInjection struct {
		Value *bool   `json:"value"`
		Path  *string `json:"path"`
		Quote *string `json:"quote"`
	}
)

// ParseOutput decodes the model's text strictly and checks every finding
// against the caps and against p: a finding must name a file the pack holds.
// A finding that fails a check is dropped and counted; a document that does
// not decode is ErrOutput.
func ParseOutput(text string, p pack.Pack) (Output, error) {
	dec := json.NewDecoder(bytes.NewReader([]byte(text)))
	dec.DisallowUnknownFields()

	var w wireOutput
	if err := dec.Decode(&w); err != nil || w.Findings == nil || w.Injection == nil {
		return Output{}, ErrOutput
	}

	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Output{}, ErrOutput
	}

	inj, ok := injection(*w.Injection, p)
	if !ok {
		return Output{}, ErrOutput
	}

	out := Output{Findings: []Finding{}, Injection: inj, Dropped: 0}

	for _, wf := range *w.Findings {
		f, ok := finding(wf, p)
		if !ok || len(out.Findings) == maxFindings {
			out.Dropped++

			continue
		}

		out.Findings = append(out.Findings, f)
	}

	return out, nil
}

func finding(w wireFinding, p pack.Pack) (Finding, bool) {
	if w.Category == nil || w.Path == nil || w.StartLine == nil || w.EndLine == nil ||
		w.Quote == nil || w.Severity == nil || w.Title == nil || w.Rationale == nil {
		return Finding{}, false
	}

	ok := validCategory(*w.Category) && validSeverity(*w.Severity) &&
		len(*w.Path) <= maxPath && p.HasFile(*w.Path) &&
		*w.StartLine >= 1 && *w.EndLine >= *w.StartLine && *w.EndLine <= maxLine &&
		text(*w.Quote, maxQuote) && text(*w.Title, maxTitle) && text(*w.Rationale, maxRationale)
	if !ok {
		return Finding{}, false
	}

	return Finding{
		Category: *w.Category, Path: review.NewUntrusted(*w.Path),
		StartLine: *w.StartLine, EndLine: *w.EndLine,
		Quote: review.NewUntrusted(*w.Quote), Severity: *w.Severity,
		Title: review.NewUntrusted(*w.Title), Rationale: review.NewUntrusted(*w.Rationale),
	}, true
}

// The paths the prompt gives the pull request's own title and body. They
// match changeset.PathTitle and changeset.PathBody, which reason may not
// import.
const (
	pathTitle = "pr://title"
	pathBody  = "pr://body"
)

// injection checks injection_suspected. When value is false its path and
// quote are ignored. When it is true and the path or quote is over its cap,
// the signal is kept and the text dropped: the report matters more than the
// quote. A path that is not a file in the pack, the title or the body is
// dropped the same way.
func injection(w wireInjection, p pack.Pack) (Injection, bool) {
	empty := review.NewUntrusted("")
	if w.Value == nil || w.Path == nil || w.Quote == nil {
		return Injection{}, false
	}

	if !*w.Value {
		return Injection{Value: false, Path: empty, Quote: empty}, true
	}

	if len(*w.Path) > maxPath || !text(*w.Quote, maxQuote) {
		return Injection{Value: true, Path: empty, Quote: empty}, true
	}

	path := *w.Path
	if path != pathTitle && path != pathBody && !p.HasFile(path) {
		path = ""
	}

	return Injection{Value: true, Path: review.NewUntrusted(path), Quote: review.NewUntrusted(*w.Quote)}, true
}

// text is a non-empty, valid UTF-8 string of at most n runes.
func text(s string, n int) bool {
	return s != "" && utf8.ValidString(s) && utf8.RuneCountInString(s) <= n
}

func validCategory(s string) bool {
	switch s {
	case "agent-instruction", "hidden-text", "workflow", "secret", "dependency", "other":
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
