package reason

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/MarselOtska/cerberus/internal/pack"
)

// schemaName names the response format; the API requires a name.
const schemaName = "cerberus_review"

// ErrBaseURL means the base URL is not one the OpenAI-compatible client may
// send a key and a pack to (pack.ValidBaseURL).
var ErrBaseURL = errors.New("reason: base_url must be https, or http to a loopback literal")

// OpenAI is the Provider for an OpenAI-compatible Chat Completions API:
// OpenAI itself, or a server that speaks its dialect, such as Ollama, vLLM
// or llama.cpp on this machine (ADR 0010). Same transport as Anthropic: no
// SDK, no proxy, no redirect, a bounded body.
type OpenAI struct {
	client

	key string
}

type openAIOption func(*OpenAI)

// NewOpenAI returns a client that sends model, and key when it is not empty,
// to baseURL's /chat/completions. It makes no request. log gets one line
// per call, with no content.
func NewOpenAI(baseURL, key, model string, log *slog.Logger) (*OpenAI, error) {
	return newOpenAI(baseURL, key, model, log)
}

func newOpenAI(baseURL, key, model string, log *slog.Logger, opts ...openAIOption) (*OpenAI, error) {
	if !pack.ValidBaseURL(baseURL) {
		return nil, ErrBaseURL
	}

	o := &OpenAI{client: newClient(model, strings.TrimSuffix(baseURL, "/")+"/chat/completions", log), key: key}

	for _, opt := range opts {
		opt(o)
	}

	return o, nil
}

type (
	oaRequest struct {
		Model               string      `json:"model"`
		Messages            []oaMessage `json:"messages"`
		MaxCompletionTokens int         `json:"max_completion_tokens"`
		ResponseFormat      oaFormat    `json:"response_format"`
	}
	oaMessage struct {
		Role    string `json:"role"`
		Content string `json:"content"`
	}
	oaFormat struct {
		Type       string   `json:"type"`
		JSONSchema oaSchema `json:"json_schema"`
	}
	oaSchema struct {
		Name   string          `json:"name"`
		Strict bool            `json:"strict"`
		Schema json.RawMessage `json:"schema"`
	}
	oaResponse struct {
		ID      string `json:"id"`
		Model   string `json:"model"`
		Choices []struct {
			FinishReason string `json:"finish_reason"`
			Message      struct {
				Content string `json:"content"`
				Refusal string `json:"refusal"`
			} `json:"message"`
		} `json:"choices"`
		Usage struct {
			PromptTokens        int `json:"prompt_tokens"`
			CompletionTokens    int `json:"completion_tokens"`
			PromptTokensDetails struct {
				CachedTokens int `json:"cached_tokens"`
			} `json:"prompt_tokens_details"`
		} `json:"usage"`
	}
	oaError struct {
		Error struct {
			Type string `json:"type"`
			Code any    `json:"code"`
		} `json:"error"`
	}
)

// Review sends req, retrying a rate limit or an overload at most twice. The
// request has the same system prompt, user text and schema as Anthropic's,
// with strict structured output, and no tools and no sampling settings.
func (o *OpenAI) Review(ctx context.Context, req Request) (Response, error) {
	body, err := json.Marshal(oaRequest{
		Model: o.model,
		Messages: []oaMessage{
			{Role: "system", Content: req.System},
			{Role: "user", Content: req.User},
		},
		MaxCompletionTokens: req.MaxTokens,
		ResponseFormat: oaFormat{
			Type:       "json_schema",
			JSONSchema: oaSchema{Name: schemaName, Strict: true, Schema: req.Schema},
		},
	})
	if err != nil {
		return Response{}, &Error{Class: ClassBadRequest, Status: 0, Type: "", RequestID: ""}
	}

	return o.call(ctx, wire{header: o.header, idHeader: "x-request-id", status: openAIStatus, success: openAISuccess}, body)
}

// header sends the key as a bearer token, and nothing when there is no key:
// a local server needs none.
func (o *OpenAI) header(h http.Header) {
	if o.key != "" {
		h.Set("authorization", "Bearer "+o.key)
	}
}

func openAISuccess(data []byte, id string) (Response, time.Duration, error) {
	var r oaResponse
	if err := json.Unmarshal(data, &r); err != nil {
		return Response{}, -1, &Error{Class: ClassInvalidOutput, Status: http.StatusOK, Type: "", RequestID: id}
	}

	if id == "" {
		id = token(r.ID)
	}

	// The prompt count includes the cached tokens; Usage counts them apart,
	// as the Messages API does.
	cached := count(r.Usage.PromptTokensDetails.CachedTokens)
	usage := Usage{
		InputTokens: count(count(r.Usage.PromptTokens) - cached), OutputTokens: count(r.Usage.CompletionTokens),
		CacheCreationTokens: 0, CacheReadTokens: cached,
	}
	out := Response{Text: "", RequestID: id, Model: r.Model, StopReason: "", Usage: usage}

	if len(r.Choices) != 1 {
		return out, -1, &Error{Class: ClassInvalidOutput, Status: http.StatusOK, Type: "", RequestID: id}
	}

	c := r.Choices[0]
	out.StopReason = token(c.FinishReason)

	// A refusal or a cut answer need not match the schema; neither is parsed.
	switch {
	case c.Message.Refusal != "" || c.FinishReason == "content_filter":
		return out, -1, &Error{Class: ClassRefused, Status: http.StatusOK, Type: "", RequestID: id}
	case c.FinishReason == "length":
		return out, -1, &Error{Class: ClassTruncated, Status: http.StatusOK, Type: "", RequestID: id}
	case c.FinishReason != "stop", c.Message.Content == "":
		return out, -1, &Error{Class: ClassInvalidOutput, Status: http.StatusOK, Type: "", RequestID: id}
	}

	out.Text = c.Message.Content

	return out, 0, nil
}

// openAIStatus reads an error response. Only error.type and the
// insufficient-quota code are kept; the message is dropped unread.
func openAIStatus(resp *http.Response, data []byte, id string, now time.Time) (Response, time.Duration, error) {
	var e oaError
	_ = json.Unmarshal(data, &e)

	err := &Error{Class: ClassBadRequest, Status: resp.StatusCode, Type: token(e.Error.Type), RequestID: id}
	wait := time.Duration(-1)

	switch resp.StatusCode {
	case http.StatusTooManyRequests:
		err.Class = ClassRateLimited
		if code, _ := e.Error.Code.(string); code == "insufficient_quota" || e.Error.Type == "insufficient_quota" {
			err.Class = ClassSpendLimit
		} else {
			wait = retryAfter(resp.Header.Get("retry-after"), now)
		}
	case http.StatusInternalServerError, http.StatusServiceUnavailable:
		err.Class, wait = ClassOverloaded, 0
	case http.StatusUnauthorized, http.StatusForbidden:
		err.Class = ClassAuth
	case http.StatusPaymentRequired:
		err.Class = ClassSpendLimit
	default:
		if resp.StatusCode >= http.StatusInternalServerError {
			err.Class = ClassOverloaded
		}
	}

	return Response{}, wait, err
}
