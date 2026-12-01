// Package reason asks a model to review a pack (threat T1, T3). It holds the
// model key and nothing else: no GitHub client, no publishing code, no tools.
// The model can only add findings; this package returns them for Verify to
// check, and nothing here decides the verdict (ADR 0005).
package reason

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/MarselOtska/cerberus/internal/pack"
)

// MaxTokens bounds the model's answer: 50 findings at their caps fit well
// under it, and it bounds the cost of a run.
const MaxTokens = 16000

// MaxInputTokens bounds the estimate of what one request sends: the pack's
// budget, plus a margin for the system prompt (about 2,000 tokens) and the
// message's own framing.
const MaxInputTokens = pack.DefaultBudgetTokens + 4096

// ErrPackTooLarge means the message built from the pack is over
// MaxInputTokens. pack.Build never makes such a pack, so this one came from
// somewhere else; it is refused before a request is paid for (T4, T8).
var ErrPackTooLarge = errors.New("reason: pack is larger than the token budget")

// Provider sends one request to a model and returns its text.
type Provider interface {
	Review(ctx context.Context, req Request) (Response, error)
}

// Request is one model call. User holds fenced pull request text; System
// holds none.
type Request struct {
	System    string
	User      string
	Schema    json.RawMessage
	MaxTokens int
}

// Response is the model's answer and what the API said about it.
type Response struct {
	Text       string
	RequestID  string
	Model      string
	StopReason string
	Usage      Usage
}

// Usage counts the tokens of one call.
type Usage struct {
	InputTokens         int `json:"input_tokens"`
	OutputTokens        int `json:"output_tokens"`
	CacheCreationTokens int `json:"cache_creation_input_tokens"`
	CacheReadTokens     int `json:"cache_read_input_tokens"`
}

// Class names why a model call gave no usable answer. model.json carries it,
// so a reader can tell a spend limit from an outage.
type Class string

// The classes of failure.
const (
	ClassRateLimited   Class = "rate_limited"
	ClassSpendLimit    Class = "spend_limit"
	ClassOverloaded    Class = "overloaded"
	ClassRefused       Class = "refused"
	ClassTruncated     Class = "truncated"
	ClassAuth          Class = "auth"
	ClassBadRequest    Class = "bad_request"
	ClassTimeout       Class = "timeout"
	ClassNetwork       Class = "network"
	ClassInvalidOutput Class = "invalid_output"
)

// Error is a failed model call. It holds the API's error type and request ID
// and never its message, which can quote the request.
type Error struct {
	Class     Class
	Status    int
	Type      string
	RequestID string
}

func (e *Error) Error() string {
	s := "reason: model call failed: " + string(e.Class)
	if e.Status != 0 {
		s += fmt.Sprintf(", status %d", e.Status)
	}

	if e.Type != "" {
		s += ", error type " + e.Type
	}

	if e.RequestID != "" {
		s += ", request id " + e.RequestID
	}

	return s
}

// Status values of model.json.
const (
	StatusOK          = "ok"
	StatusUnavailable = "unavailable"
)

// Result is what model.json holds.
type Result struct {
	Status        string
	Class         Class
	Model         string
	RequestID     string
	HeadSHA       string
	PromptVersion string
	PromptSHA256  string
	Usage         Usage
	Output        Output
}

// Review asks prov about p. A failed call is not an error: it comes back as
// a Result with StatusUnavailable and its Class, so the run can say the
// model did not answer (D6). The error is for what is wrong on this side: a
// nonce that cannot be drawn or a message that cannot be built.
func Review(ctx context.Context, prov Provider, p pack.Pack) (Result, error) {
	return reviewWith(ctx, prov, p, defaultRand())
}

func reviewWith(ctx context.Context, prov Provider, p pack.Pack, rnd io.Reader) (Result, error) {
	res := Result{
		Status: StatusUnavailable, Class: "", Model: p.Model, RequestID: "", HeadSHA: p.HeadSHA,
		PromptVersion: PromptVersion, PromptSHA256: PromptSHA256(), Usage: Usage{},
		Output: Output{Findings: []Finding{}, Injection: Injection{}, Dropped: 0},
	}

	f, err := drawFence(rnd, p)
	if err != nil {
		return Result{}, err
	}

	user, err := userText(p, f)
	if err != nil {
		return Result{}, err
	}

	// Decode caps pack.json at 2 MiB, which is far more than the budget, so
	// the budget is checked again here, where the pack crosses into a paid
	// request.
	if pack.EstimateTokens(SystemPrompt())+pack.EstimateTokens(user) > MaxInputTokens {
		return Result{}, ErrPackTooLarge
	}

	resp, err := prov.Review(ctx, Request{System: SystemPrompt(), User: user, Schema: Schema(), MaxTokens: MaxTokens})
	if err != nil {
		var me *Error
		if !errors.As(err, &me) {
			me = &Error{Class: ClassNetwork, Status: 0, Type: "", RequestID: ""}
		}

		// A refused or cut answer is billed, so its usage is kept.
		res.Class, res.RequestID, res.Usage = me.Class, me.RequestID, resp.Usage

		return res, nil
	}

	res.RequestID, res.Usage = resp.RequestID, resp.Usage
	// The API names the model snapshot that answered; it is kept only if it
	// has the form of a model name.
	if pack.ValidModelFor(p.Provider, resp.Model) {
		res.Model = resp.Model
	}

	out, err := ParseOutput(resp.Text, p)
	if err != nil {
		res.Class = ClassInvalidOutput

		return res, nil //nolint:nilerr // output that does not parse is a model failure, reported in res (D6).
	}

	res.Status, res.Output = StatusOK, out

	return res, nil
}
