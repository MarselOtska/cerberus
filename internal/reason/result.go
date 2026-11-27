package reason

import (
	"bytes"
	"encoding/json"
	"fmt"
)

// ResultFormat is the version of model.json. S12 refuses any other.
const ResultFormat = 1

type (
	wireResult struct {
		Format        int           `json:"format"`
		Status        string        `json:"status"`
		ErrorClass    string        `json:"error_class,omitempty"`
		Model         string        `json:"model"`
		RequestID     string        `json:"request_id"`
		HeadSHA       string        `json:"head_sha"`
		PromptVersion string        `json:"prompt_version"`
		PromptSHA256  string        `json:"prompt_sha256"`
		Usage         Usage         `json:"usage"`
		Findings      []wireFinding `json:"findings"`
		Injection     wireInjection `json:"injection_suspected"`
		Dropped       int           `json:"dropped_invalid"`
	}
)

// Encode renders r as model.json. The model's strings are written as it gave
// them, inside JSON strings; Verify reads them next and Report escapes what
// it shows. This is the one other place in Reason that calls Untrusted.Raw.
func (r Result) Encode() ([]byte, error) {
	str := func(s string) *string { return &s }
	num := func(n int) *int { return &n }

	w := wireResult{
		Format: ResultFormat, Status: r.Status, ErrorClass: string(r.Class), Model: r.Model,
		RequestID: r.RequestID, HeadSHA: r.HeadSHA, PromptVersion: r.PromptVersion, PromptSHA256: r.PromptSHA256,
		Usage: r.Usage, Findings: make([]wireFinding, 0, len(r.Output.Findings)),
		Injection: wireInjection{Value: &r.Output.Injection.Value, Path: str(r.Output.Injection.Path.Raw()), Quote: str(r.Output.Injection.Quote.Raw())},
		Dropped:   r.Output.Dropped,
	}

	for _, f := range r.Output.Findings {
		w.Findings = append(w.Findings, wireFinding{
			Category: str(f.Category), Path: str(f.Path.Raw()),
			StartLine: num(f.StartLine), EndLine: num(f.EndLine),
			Quote: str(f.Quote.Raw()), Severity: str(f.Severity),
			Title: str(f.Title.Raw()), Rationale: str(f.Rationale.Raw()),
		})
	}

	var buf bytes.Buffer

	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")

	if err := enc.Encode(w); err != nil {
		return nil, fmt.Errorf("reason: model.json: %w", err)
	}

	return buf.Bytes(), nil
}
