package reason

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
)

const okBody = `{"id":"msg_01","model":"claude-opus-5-5-20261101","stop_reason":"end_turn",` +
	`"content":[{"type":"text","text":"{\"findings\":[]}"}],` +
	`"usage":{"input_tokens":10,"output_tokens":5,"cache_creation_input_tokens":3,"cache_read_input_tokens":2}}`

// quotedMessage stands in for an error message that quotes the request.
const quotedMessage = "QUOTED-PR-TEXT"

type reply struct {
	status  int
	headers map[string]string
	body    string
}

// fakeAPI answers with replies in order and records every request.
type fakeAPI struct {
	mu      sync.Mutex
	replies []reply
	reqs    []*http.Request
	bodies  [][]byte
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)

	f.mu.Lock()
	f.reqs = append(f.reqs, r)
	f.bodies = append(f.bodies, body)
	rep := f.replies[min(len(f.reqs), len(f.replies))-1]
	f.mu.Unlock()

	for k, v := range rep.headers {
		w.Header().Set(k, v)
	}

	w.WriteHeader(rep.status)
	_, _ = io.WriteString(w, rep.body)
}

type harness struct {
	api   *fakeAPI
	a     *Anthropic
	waits []time.Duration
	log   bytes.Buffer
}

func newHarness(t *testing.T, replies ...reply) *harness {
	t.Helper()

	h := &harness{api: &fakeAPI{replies: replies}}
	srv := httptest.NewServer(h.api)
	t.Cleanup(srv.Close)

	h.a = newAnthropic("sk-test-key", "claude-opus-5-5", slog.New(slog.NewJSONHandler(&h.log, nil)), func(a *Anthropic) {
		a.url = srv.URL
		a.http.Transport = srv.Client().Transport
		a.sleep = func(_ context.Context, d time.Duration) error {
			h.waits = append(h.waits, d)

			return nil
		}
	})

	return h
}

func testRequest() Request {
	return Request{System: "the system prompt", User: "the user text", Schema: Schema(), MaxTokens: MaxTokens}
}

func errorBody(typ string) string {
	return `{"type":"error","error":{"type":"` + typ + `","message":"` + quotedMessage + `"},"request_id":"req_body"}`
}

func TestRequestShape(t *testing.T) {
	t.Parallel()

	h := newHarness(t, reply{status: 200, body: okBody})
	if _, err := h.a.Review(context.Background(), testRequest()); err != nil {
		t.Fatal(err)
	}

	r := h.api.reqs[0]
	gotHeaders := map[string]string{
		"method": r.Method, "x-api-key": r.Header.Get("x-api-key"),
		"anthropic-version": r.Header.Get("anthropic-version"), "content-type": r.Header.Get("content-type"),
		"anthropic-beta": r.Header.Get("anthropic-beta"),
	}
	wantHeaders := map[string]string{
		"method": "POST", "x-api-key": "sk-test-key", "anthropic-version": "2026-10-21",
		"content-type": "application/json", "anthropic-beta": "",
	}

	if diff := cmp.Diff(wantHeaders, gotHeaders); diff != "" {
		t.Errorf("headers (-want +got):\n%s", diff)
	}

	var body map[string]any
	if err := json.Unmarshal(h.api.bodies[0], &body); err != nil {
		t.Fatal(err)
	}

	var schema any
	if err := json.Unmarshal(Schema(), &schema); err != nil {
		t.Fatal(err)
	}

	want := map[string]any{
		"model":      "claude-opus-5-5",
		"max_tokens": float64(MaxTokens),
		"system": []any{map[string]any{
			"type": "text", "text": "the system prompt", "cache_control": map[string]any{"type": "ephemeral"},
		}},
		"messages": []any{map[string]any{
			"role": "user", "content": []any{map[string]any{"type": "text", "text": "the user text"}},
		}},
		"output_config": map[string]any{
			"effort": "high", "format": map[string]any{"type": "json_schema", "schema": schema},
		},
	}

	// The whole body is compared, so temperature, top_p, top_k, thinking,
	// tools and stream are absent.
	if diff := cmp.Diff(want, body); diff != "" {
		t.Errorf("request body (-want +got):\n%s", diff)
	}
}

func TestResponses(t *testing.T) {
	t.Parallel()

	stop := func(reason string) string {
		return strings.Replace(okBody, `"end_turn"`, `"`+reason+`"`, 1)
	}

	tests := []struct {
		name      string
		replies   []reply
		wantText  string
		wantClass Class
		wantID    string
		wantCalls int
		wantWaits []time.Duration
	}{
		{name: "success", replies: []reply{{200, map[string]string{"request-id": "req_hdr"}, okBody}}, wantText: `{"findings":[]}`, wantID: "req_hdr", wantCalls: 1},
		{name: "success without header id", replies: []reply{{200, nil, okBody}}, wantText: `{"findings":[]}`, wantID: "msg_01", wantCalls: 1},
		{name: "refusal", replies: []reply{{200, nil, stop("refusal")}}, wantClass: ClassRefused, wantID: "msg_01", wantCalls: 1},
		{name: "max tokens", replies: []reply{{200, nil, stop("max_tokens")}}, wantClass: ClassTruncated, wantID: "msg_01", wantCalls: 1},
		{name: "context window", replies: []reply{{200, nil, stop("model_context_window_exceeded")}}, wantClass: ClassTruncated, wantID: "msg_01", wantCalls: 1},
		{name: "tool use is not an answer", replies: []reply{{200, nil, stop("tool_use")}}, wantClass: ClassInvalidOutput, wantID: "msg_01", wantCalls: 1},
		{name: "no text", replies: []reply{{200, nil, strings.Replace(okBody, `"type":"text"`, `"type":"thinking"`, 1)}}, wantClass: ClassInvalidOutput, wantID: "msg_01", wantCalls: 1},
		{name: "not JSON", replies: []reply{{200, nil, "<html>"}}, wantClass: ClassInvalidOutput, wantCalls: 1},
		{name: "oversize", replies: []reply{{200, nil, strings.Repeat("x", maxResponse+1)}}, wantClass: ClassInvalidOutput, wantCalls: 1},
		{
			name:     "rate limit then success",
			replies:  []reply{{429, map[string]string{"retry-after": "7"}, errorBody("rate_limit_error")}, {200, nil, okBody}},
			wantText: `{"findings":[]}`, wantID: "msg_01", wantCalls: 2, wantWaits: []time.Duration{7 * time.Second},
		},
		{
			name:      "rate limit wait is capped",
			replies:   []reply{{429, map[string]string{"retry-after": "3600"}, errorBody("rate_limit_error")}},
			wantClass: ClassRateLimited, wantID: "req_body", wantCalls: 3, wantWaits: []time.Duration{maxRetryAfter, maxRetryAfter},
		},
		{
			name:     "rate limit without retry-after",
			replies:  []reply{{429, nil, errorBody("rate_limit_error")}, {200, nil, okBody}},
			wantText: `{"findings":[]}`, wantID: "msg_01", wantCalls: 2, wantWaits: []time.Duration{defaultRetryAfter},
		},
		{
			name:      "spend limit is not retried",
			replies:   []reply{{429, nil, `{"type":"error","error":{"type":"rate_limit_error","message":"` + quotedMessage + `","details":{"error_code":"enforced_spend_limit_reached"}}}`}},
			wantClass: ClassSpendLimit, wantCalls: 1,
		},
		{
			name:      "overloaded backs off",
			replies:   []reply{{529, nil, errorBody("overloaded_error")}},
			wantClass: ClassOverloaded, wantID: "req_body", wantCalls: 3, wantWaits: []time.Duration{2 * time.Second, 8 * time.Second},
		},
		{
			name:     "server error then success",
			replies:  []reply{{500, nil, errorBody("api_error")}, {200, nil, okBody}},
			wantText: `{"findings":[]}`, wantID: "msg_01", wantCalls: 2, wantWaits: []time.Duration{2 * time.Second},
		},
		{name: "bad gateway is not retried", replies: []reply{{502, nil, "<html>"}}, wantClass: ClassOverloaded, wantCalls: 1},
		{name: "auth is not retried", replies: []reply{{401, nil, errorBody("authentication_error")}}, wantClass: ClassAuth, wantID: "req_body", wantCalls: 1},
		{name: "forbidden", replies: []reply{{403, nil, errorBody("permission_error")}}, wantClass: ClassAuth, wantID: "req_body", wantCalls: 1},
		{name: "billing", replies: []reply{{402, nil, errorBody("billing_error")}}, wantClass: ClassSpendLimit, wantID: "req_body", wantCalls: 1},
		{name: "bad request", replies: []reply{{400, map[string]string{"request-id": "req_hdr"}, errorBody("invalid_request_error")}}, wantClass: ClassBadRequest, wantID: "req_hdr", wantCalls: 1},
		{name: "redirect is refused", replies: []reply{{307, map[string]string{"location": "https://elsewhere.invalid/"}, ""}}, wantClass: ClassNetwork, wantCalls: 1},
		{name: "hostile request id is dropped", replies: []reply{{400, map[string]string{"request-id": "req/../x"}, `{"error":{"type":"a b"}}`}}, wantClass: ClassBadRequest, wantCalls: 1},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, tc.replies...)
			resp, err := h.a.Review(context.Background(), testRequest())

			checkCall(t, h.api, h.waits, h.log.String(), resp, err, tc.wantClass, []any{tc.wantText, tc.wantID, tc.wantCalls, tc.wantWaits})
		})
	}
}

// checkCall compares the text, request ID, call count and waits of a call,
// and checks that the error and the log hold neither the API's message nor
// the key.
func checkCall(t *testing.T, api *fakeAPI, waits []time.Duration, log string, resp Response, err error, wantClass Class, want []any) {
	t.Helper()

	var me *Error

	switch {
	case wantClass == "" && err != nil:
		t.Fatalf("err = %v", err)
	case wantClass != "" && (!errors.As(err, &me) || me.Class != wantClass):
		t.Fatalf("err = %v, want class %s", err, wantClass)
	}

	id := resp.RequestID
	if me != nil {
		id = me.RequestID
	}

	if diff := cmp.Diff(want, []any{resp.Text, id, len(api.reqs), waits}); diff != "" {
		t.Errorf("text, request id, calls, waits (-want +got):\n%s", diff)
	}

	// The API's message can quote the request; it never leaves.
	for name, s := range map[string]string{"error": errString(err), "log": log} {
		if strings.Contains(s, quotedMessage) || strings.Contains(s, "sk-test-key") {
			t.Errorf("%s leaks the API message or the key: %s", name, s)
		}
	}
}

func errString(err error) string {
	if err == nil {
		return ""
	}

	return err.Error()
}

func TestUsageAndLog(t *testing.T) {
	t.Parallel()

	h := newHarness(t, reply{200, map[string]string{"request-id": "req_hdr"}, okBody})

	resp, err := h.a.Review(context.Background(), testRequest())
	if err != nil {
		t.Fatal(err)
	}

	want := Usage{InputTokens: 10, OutputTokens: 5, CacheCreationTokens: 3, CacheReadTokens: 2}
	if diff := cmp.Diff(want, resp.Usage); diff != "" {
		t.Errorf("usage (-want +got):\n%s", diff)
	}

	var line map[string]any
	if err := json.Unmarshal(h.log.Bytes(), &line); err != nil {
		t.Fatalf("one JSON log line expected: %v: %s", err, h.log.String())
	}

	for _, k := range []string{"time", "level", "msg", "duration"} {
		delete(line, k)
	}

	wantLine := map[string]any{
		"model": "claude-opus-5-5", "request_id": "req_hdr", "stop_reason": "end_turn",
		"input_tokens": float64(10), "output_tokens": float64(5),
		"cache_creation_input_tokens": float64(3), "cache_read_input_tokens": float64(2),
		"attempts": float64(1),
	}

	// Only these keys: no prompt, no answer, no key.
	if diff := cmp.Diff(wantLine, line); diff != "" {
		t.Errorf("log line (-want +got):\n%s", diff)
	}
}

func TestCancelledWaitStops(t *testing.T) {
	t.Parallel()

	h := newHarness(t, reply{529, nil, errorBody("overloaded_error")})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// The run is cancelled while it waits to retry.
	h.a.sleep = func(ctx context.Context, d time.Duration) error {
		cancel()

		return sleepContext(ctx, d)
	}

	_, err := h.a.Review(ctx, testRequest())

	var me *Error
	if !errors.As(err, &me) || me.Class != ClassTimeout || len(h.api.reqs) != 1 {
		t.Fatalf("err = %v after %d calls, want timeout after 1", err, len(h.api.reqs))
	}
}

func TestRetryAfter(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 11, 27, 9, 0, 0, 0, time.UTC)
	date := func(d time.Duration) string { return now.Add(d).Format(http.TimeFormat) }

	tests := map[string]time.Duration{
		"": defaultRetryAfter, "x": defaultRetryAfter, "-1": defaultRetryAfter,
		"0": time.Millisecond, "4": 4 * time.Second, "61": maxRetryAfter,
		date(7 * time.Second): 7 * time.Second, date(-time.Hour): time.Millisecond,
		date(time.Hour): maxRetryAfter, "Fri, 27 Nov 2026 09:00:07": defaultRetryAfter,
	}

	for in, want := range tests {
		if got := retryAfter(in, now); got != want {
			t.Errorf("retryAfter(%q) = %v, want %v", in, got, want)
		}
	}
}

// TestNoProxy: the key is not routed through a proxy set in the environment.
func TestNoProxy(t *testing.T) {
	t.Parallel()

	tr, ok := NewAnthropic("k", "m", nil).http.Transport.(*http.Transport)
	if !ok || tr.Proxy != nil {
		t.Errorf("transport %T has a proxy function", NewAnthropic("k", "m", nil).http.Transport)
	}
}

// Counts outside 0..1<<30 are clamped, as for OpenAI, so model.json stays
// one Verify accepts.
func TestAnthropicUsageClamps(t *testing.T) {
	t.Parallel()

	body := strings.NewReplacer(`"input_tokens":10`, `"input_tokens":-1`, `"output_tokens":5`, `"output_tokens":4000000000000`,
		`"cache_creation_input_tokens":3`, `"cache_creation_input_tokens":-7`, `"cache_read_input_tokens":2`, `"cache_read_input_tokens":4000000000000`).Replace(okBody)
	h := newHarness(t, reply{200, nil, body})

	resp, err := h.a.Review(context.Background(), testRequest())
	if err != nil {
		t.Fatal(err)
	}

	want := Usage{InputTokens: 0, OutputTokens: 1 << 30, CacheCreationTokens: 0, CacheReadTokens: 1 << 30}
	if diff := cmp.Diff(want, resp.Usage); diff != "" {
		t.Errorf("usage (-want +got):\n%s", diff)
	}
}
