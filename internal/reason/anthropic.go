package reason

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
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

	attemptTimeout = 5 * time.Minute
	maxResponse    = 4 << 20
	maxAttempts    = 3

	defaultRetryAfter = 5 * time.Second
	maxRetryAfter     = 60 * time.Second
)

// backoff is the wait before the second and the third attempt after a 500
// or a 529.
var backoff = [...]time.Duration{2 * time.Second, 8 * time.Second} //nolint:gochecknoglobals // fixed table, never written.

// tokenPattern bounds what the API's error type and request ID may be before
// they go into an error or a log line.
var tokenPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`) //nolint:gochecknoglobals // compiled once, never written.

// errRedirect refuses every redirect, so the key goes nowhere a response
// points to.
var errRedirect = errors.New("redirect refused")

// Anthropic is the Provider for the Claude Messages API.
type Anthropic struct {
	key   string
	model string
	url   string
	http  *http.Client
	log   *slog.Logger
	sleep func(context.Context, time.Duration) error
	now   func() time.Time
}

type option func(*Anthropic)

// NewAnthropic returns a client that sends model and key to the Messages
// API. It makes no request. log gets one line per call, with no content.
func NewAnthropic(key, model string, log *slog.Logger) *Anthropic {
	return newAnthropic(key, model, log)
}

func newAnthropic(key, model string, log *slog.Logger, opts ...option) *Anthropic {
	a := &Anthropic{
		key: key, model: model, url: messagesURL, log: log,
		http: &http.Client{
			Transport:     directTransport(),
			CheckRedirect: func(*http.Request, []*http.Request) error { return errRedirect },
			Jar:           nil,
			Timeout:       attemptTimeout,
		},
		sleep: sleepContext,
		now:   time.Now,
	}

	for _, o := range opts {
		o(a)
	}

	return a
}

// directTransport is the default transport without a proxy: HTTPS_PROXY on a
// runner would otherwise route the key through that proxy.
func directTransport() *http.Transport {
	t, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return &http.Transport{Proxy: nil, ForceAttemptHTTP2: true}
	}

	c := t.Clone()
	c.Proxy = nil

	return c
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

	start := a.now()

	resp, attempts, err := a.retry(ctx, body)

	a.logCall(resp, err, attempts, a.now().Sub(start))

	return resp, err
}

func (a *Anthropic) retry(ctx context.Context, body []byte) (Response, int, error) {
	for attempt := 1; ; attempt++ {
		resp, wait, err := a.attempt(ctx, body)
		if err == nil || wait < 0 || attempt == maxAttempts {
			return resp, attempt, err
		}

		if wait == 0 {
			wait = backoff[attempt-1]
		}

		if err := a.sleep(ctx, wait); err != nil {
			return Response{}, attempt, &Error{Class: ClassTimeout, Status: 0, Type: "", RequestID: ""}
		}
	}
}

// attempt sends one request. wait says what to do on failure: below zero do
// not retry, zero back off, above zero wait that long.
func (a *Anthropic) attempt(ctx context.Context, body []byte) (Response, time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.url, bytes.NewReader(body))
	if err != nil {
		return Response{}, -1, &Error{Class: ClassBadRequest, Status: 0, Type: "", RequestID: ""}
	}

	req.Header.Set("x-api-key", a.key)
	req.Header.Set("anthropic-version", apiVersion)
	req.Header.Set("content-type", "application/json")

	resp, err := a.http.Do(req)
	if err != nil {
		return Response{}, -1, transportError(ctx, err)
	}
	defer func() { _ = resp.Body.Close() }()

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	id := token(resp.Header.Get("request-id"))

	switch {
	case err != nil:
		return Response{}, -1, &Error{Class: classOfReadError(ctx), Status: resp.StatusCode, Type: "", RequestID: id}
	case len(data) > maxResponse:
		return Response{}, -1, &Error{Class: ClassInvalidOutput, Status: resp.StatusCode, Type: "", RequestID: id}
	case resp.StatusCode != http.StatusOK:
		return statusError(resp, data, id, a.now())
	}

	return success(data, id)
}

func success(data []byte, id string) (Response, time.Duration, error) {
	var r apiResponse
	if err := json.Unmarshal(data, &r); err != nil {
		return Response{}, -1, &Error{Class: ClassInvalidOutput, Status: http.StatusOK, Type: "", RequestID: id}
	}

	if id == "" {
		id = token(r.ID)
	}

	out := Response{Text: "", RequestID: id, Model: r.Model, StopReason: token(r.StopReason), Usage: r.Usage}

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

// retryAfter reads retry-after as seconds or as an HTTP date, capped at a
// minute; a missing or unreadable value waits five seconds.
func retryAfter(v string, now time.Time) time.Duration {
	v = strings.TrimSpace(v)

	var d time.Duration

	if n, err := strconv.Atoi(v); err == nil && n >= 0 {
		d = time.Duration(n) * time.Second
	} else if t, err := http.ParseTime(v); err == nil {
		d = max(t.Sub(now), 0)
	} else {
		return defaultRetryAfter
	}

	if d > maxRetryAfter {
		return maxRetryAfter
	}

	if d < time.Millisecond {
		return time.Millisecond
	}

	return d
}

func transportError(ctx context.Context, err error) error {
	if ctx.Err() != nil || isTimeout(err) {
		return &Error{Class: ClassTimeout, Status: 0, Type: "", RequestID: ""}
	}

	return &Error{Class: ClassNetwork, Status: 0, Type: "", RequestID: ""}
}

func classOfReadError(ctx context.Context) Class {
	if ctx.Err() != nil {
		return ClassTimeout
	}

	return ClassNetwork
}

func isTimeout(err error) bool {
	var ue *url.Error

	return errors.As(err, &ue) && ue.Timeout()
}

// token keeps s only if it is a short run of letters, digits, "-" and "_".
func token(s string) string {
	if tokenPattern.MatchString(s) {
		return s
	}

	return ""
}

func (a *Anthropic) logCall(resp Response, err error, attempts int, took time.Duration) {
	if a.log == nil {
		return
	}

	attrs := []any{
		slog.String("model", a.model),
		slog.String("request_id", resp.RequestID),
		slog.String("stop_reason", resp.StopReason),
		slog.Int("input_tokens", resp.Usage.InputTokens),
		slog.Int("output_tokens", resp.Usage.OutputTokens),
		slog.Int("cache_creation_input_tokens", resp.Usage.CacheCreationTokens),
		slog.Int("cache_read_input_tokens", resp.Usage.CacheReadTokens),
		slog.Int("attempts", attempts),
		slog.Duration("duration", took),
	}

	var me *Error
	if errors.As(err, &me) {
		if resp.RequestID == "" {
			attrs[1] = slog.String("request_id", me.RequestID)
		}

		a.log.Warn("reason: model call failed", append(attrs, slog.String("class", string(me.Class)))...)

		return
	}

	a.log.Info("reason: model call", attrs...)
}

func sleepContext(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()

	select {
	case <-ctx.Done():
		return fmt.Errorf("reason: %w", ctx.Err())
	case <-t.C:
		return nil
	}
}
