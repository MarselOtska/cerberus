package reason

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"time"
)

// The Messages API, as the in-house client calls it (ADR 0005). No SDK: the
// key holder links no third-party code, as with the GitHub client (ADR 0008).
const (
	messagesURL = "https://api.anthropic.com/v1/messages"
	apiVersion  = "2026-10-21"

	// effort is sent explicitly: the API's default is medium, and a security
	// review should spend the reasoning a careful reviewer would.
	effort = "high"
)

// Anthropic is the Provider for the Claude Messages API.
type Anthropic struct {
	client

	key string
}

type option func(*Anthropic)

// NewAnthropic returns a client that sends model and key to the Messages
// API. It makes no request. log gets one line per call, with no content.
func NewAnthropic(key, model string, log *slog.Logger) *Anthropic {
	return newAnthropic(key, model, log)
}

func newAnthropic(key, model string, log *slog.Logger, opts ...option) *Anthropic {
	a := &Anthropic{client: newClient(model, messagesURL, log), key: key}

	for _, o := range opts {
		o(a)
	}

	return a
}

type (
	apiRequest struct {
		Model        string        `json:"model"`
		MaxTokens    int           `json:"max_tokens"`
		System       []apiText     `json:"system"`
		Messages     []apiMessage  `json:"messages"`
		OutputConfig apiOutputConf `json:"output_config"`
	}
	apiText struct {
		Type         string        `json:"type"`
		Text         string        `json:"text"`
		CacheControl *apiCacheCtrl `json:"cache_control,omitempty"`
	}
	apiCacheCtrl struct {
		Type string `json:"type"`
	}
	apiMessage struct {
		Role    string    `json:"role"`
		Content []apiText `json:"content"`
	}
	apiOutputConf struct {
		Effort string    `json:"effort"`
		Format apiFormat `json:"format"`
	}
	apiFormat struct {
		Type   string          `json:"type"`
		Schema json.RawMessage `json:"schema"`
	}
	apiResponse struct {
		ID         string `json:"id"`
		Model      string `json:"model"`
		StopReason string `json:"stop_reason"`
		Content    []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		Usage Usage `json:"usage"`
	}
	apiError struct {
		Error struct {
			Type    string `json:"type"`
			Details struct {
				ErrorCode string `json:"error_code"`
			} `json:"details"`
		} `json:"error"`
		RequestID string `json:"request_id"`
	}
)

// Review sends req, retrying a rate limit or an overload at most twice.
func (a *Anthropic) Review(ctx context.Context, req Request) (Response, error) {
	body, err := json.Marshal(apiRequest{
		Model: a.model, MaxTokens: req.MaxTokens,
		System:       []apiText{{Type: "text", Text: req.System, CacheControl: &apiCacheCtrl{Type: "ephemeral"}}},
		Messages:     []apiMessage{{Role: "user", Content: []apiText{{Type: "text", Text: req.User, CacheControl: nil}}}},
		OutputConfig: apiOutputConf{Effort: effort, Format: apiFormat{Type: "json_schema", Schema: req.Schema}},
	})
	if err != nil {
		return Response{}, &Error{Class: ClassBadRequest, Status: 0, Type: "", RequestID: ""}
	}

	return a.call(ctx, wire{header: a.header, idHeader: "request-id", status: statusError, success: success}, body)
}

func (a *Anthropic) header(h http.Header) {
	h.Set("x-api-key", a.key)
	h.Set("anthropic-version", apiVersion)
}

func success(data []byte, id string) (Response, time.Duration, error) {
	var r apiResponse
	if err := json.Unmarshal(data, &r); err != nil {
		return Response{}, -1, &Error{Class: ClassInvalidOutput, Status: http.StatusOK, Type: "", RequestID: id}
	}

	if id == "" {
		id = token(r.ID)
	}

	out := Response{Text: "", RequestID: id, Model: r.Model, StopReason: token(r.StopReason), Usage: Usage{
		InputTokens: count(r.Usage.InputTokens), OutputTokens: count(r.Usage.OutputTokens),
		CacheCreationTokens: count(r.Usage.CacheCreationTokens), CacheReadTokens: count(r.Usage.CacheReadTokens),
	}}

	// A refusal or a cut answer need not match the schema; neither is parsed.
	switch r.StopReason {
	case "end_turn":
	case "refusal":
		return out, -1, &Error{Class: ClassRefused, Status: http.StatusOK, Type: "", RequestID: id}
	case "max_tokens", "model_context_window_exceeded":
		return out, -1, &Error{Class: ClassTruncated, Status: http.StatusOK, Type: "", RequestID: id}
	default:
		return out, -1, &Error{Class: ClassInvalidOutput, Status: http.StatusOK, Type: "", RequestID: id}
	}

	var text strings.Builder

	for _, c := range r.Content {
		if c.Type == "text" {
			text.WriteString(c.Text)
		}
	}

	if text.Len() == 0 {
		return out, -1, &Error{Class: ClassInvalidOutput, Status: http.StatusOK, Type: "", RequestID: id}
	}

	out.Text = text.String()

	return out, 0, nil
}

// statusError reads an error response. Only error.type, the spend-limit code
// and the request ID are kept; the message is dropped unread.
func statusError(resp *http.Response, data []byte, id string, now time.Time) (Response, time.Duration, error) {
	var e apiError
	_ = json.Unmarshal(data, &e)

	if id == "" {
		id = token(e.RequestID)
	}

	err := &Error{Class: ClassBadRequest, Status: resp.StatusCode, Type: token(e.Error.Type), RequestID: id}
	wait := time.Duration(-1)

	switch resp.StatusCode {
	case http.StatusTooManyRequests:
		err.Class = ClassRateLimited
		if e.Error.Details.ErrorCode == "enforced_spend_limit_reached" {
			err.Class = ClassSpendLimit
		} else {
			wait = retryAfter(resp.Header.Get("retry-after"), now)
		}
	case http.StatusInternalServerError, 529:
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
