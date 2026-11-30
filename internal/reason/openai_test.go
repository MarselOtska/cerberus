package reason

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
)

const oaOK = `{"id":"chatcmpl-01","object":"chat.completion","model":"gpt-5-mini-2026-08-07",` +
	`"choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"{\"findings\":[]}","refusal":null}}],` +
	`"usage":{"prompt_tokens":12,"completion_tokens":5,"total_tokens":17,"prompt_tokens_details":{"cached_tokens":2}}}`

type oaHarness struct {
	api   *fakeAPI
	o     *OpenAI
	waits []time.Duration
	log   bytes.Buffer
}

func newOAHarness(t *testing.T, key string, replies ...reply) *oaHarness {
	t.Helper()

	h := &oaHarness{api: &fakeAPI{replies: replies}}
	srv := httptest.NewServer(h.api)
	t.Cleanup(srv.Close)

	o, err := newOpenAI(srv.URL+"/v1/", key, "gpt-5-mini", slog.New(slog.NewJSONHandler(&h.log, nil)), func(o *OpenAI) {
		o.http.Transport = srv.Client().Transport
		o.sleep = recordSleep(&h.waits)
	})
	if err != nil {
		t.Fatal(err)
	}

	h.o = o

	return h
}

func TestOpenAIRequestShape(t *testing.T) {
	t.Parallel()

	h := newOAHarness(t, "sk-test-key", reply{200, nil, oaOK})
	if _, err := h.o.Review(context.Background(), testRequest()); err != nil {
		t.Fatal(err)
	}

	r := h.api.reqs[0]

	got := map[string]string{
		"method": r.Method, "path": r.URL.Path, "query": r.URL.RawQuery,
		"authorization": r.Header.Get("authorization"), "content-type": r.Header.Get("content-type"),
	}
	want := map[string]string{
		"method": "POST", "path": "/v1/chat/completions", "query": "",
		"authorization": "Bearer sk-test-key", "content-type": "application/json",
	}

	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("request (-want +got):\n%s", diff)
	}

	// The key is in the Authorization header and nowhere else.
	for name, values := range r.Header {
		if strings.EqualFold(name, "authorization") {
			continue
		}

		for _, v := range values {
			if strings.Contains(v, "sk-test-key") {
				t.Errorf("header %s carries the key", name)
			}
		}
	}

	if bytes.Contains(h.api.bodies[0], []byte("sk-test-key")) || strings.Contains(r.URL.String(), "sk-test-key") {
		t.Error("the key is in the body or the URL")
	}

	var body map[string]any
	if err := json.Unmarshal(h.api.bodies[0], &body); err != nil {
		t.Fatal(err)
	}

	var schema any
	if err := json.Unmarshal(Schema(), &schema); err != nil {
		t.Fatal(err)
	}

	// The whole body is compared, so tools, tool_choice, temperature, top_p,
	// seed, stream and any other field fail this test if they appear.
	wantBody := map[string]any{
		"model": "gpt-5-mini",
		"messages": []any{
			map[string]any{"role": "system", "content": "the system prompt"},
			map[string]any{"role": "user", "content": "the user text"},
		},
		"max_completion_tokens": float64(MaxTokens),
		"response_format": map[string]any{
			"type": "json_schema",
			"json_schema": map[string]any{
				"name": "cerberus_review", "strict": true, "schema": schema,
			},
		},
	}

	if diff := cmp.Diff(wantBody, body); diff != "" {
		t.Errorf("body (-want +got):\n%s", diff)
	}
}

// TestOpenAISystemPrompt: the provider sends the system prompt Review builds,
// the same one Anthropic gets, as the system message.
func TestOpenAISystemPrompt(t *testing.T) {
	t.Parallel()

	h := newOAHarness(t, "", reply{200, nil, oaOK})
	if _, err := Review(context.Background(), h.o, testPack(t)); err != nil {
		t.Fatal(err)
	}

	var body struct {
		Messages []oaMessage `json:"messages"`
	}
	if err := json.Unmarshal(h.api.bodies[0], &body); err != nil {
		t.Fatal(err)
	}

	if len(body.Messages) != 2 || body.Messages[0].Role != "system" || body.Messages[0].Content != SystemPrompt() {
		t.Errorf("the first message is not the system prompt")
	}
}

func TestOpenAINoKeyNoHeader(t *testing.T) {
	t.Parallel()

	h := newOAHarness(t, "", reply{200, nil, oaOK})
	if _, err := h.o.Review(context.Background(), testRequest()); err != nil {
		t.Fatal(err)
	}

	r := h.api.reqs[0]
	for _, name := range []string{"authorization", "x-api-key", "api-key"} {
		if v, ok := r.Header[http.CanonicalHeaderKey(name)]; ok {
			t.Errorf("header %s = %q sent without a key", name, v)
		}
	}
}

func TestOpenAIResponses(t *testing.T) {
	t.Parallel()

	choice := func(from, to string) string { return strings.Replace(oaOK, from, to, 1) }

	tests := []struct {
		name      string
		replies   []reply
		wantText  string
		wantClass Class
		wantID    string
		wantCalls int
		wantWaits []time.Duration
	}{
		{name: "success", replies: []reply{{200, map[string]string{"x-request-id": "req_hdr"}, oaOK}}, wantText: contractText, wantID: "req_hdr", wantCalls: 1},
		{name: "success without header id", replies: []reply{{200, nil, oaOK}}, wantText: contractText, wantID: "chatcmpl-01", wantCalls: 1},
		{name: "content filter", replies: []reply{{200, nil, choice(`"stop"`, `"content_filter"`)}}, wantClass: ClassRefused, wantID: "chatcmpl-01", wantCalls: 1},
		{name: "tool calls are not an answer", replies: []reply{{200, nil, choice(`"stop"`, `"tool_calls"`)}}, wantClass: ClassInvalidOutput, wantID: "chatcmpl-01", wantCalls: 1},
		{name: "empty content", replies: []reply{{200, nil, choice(`"{\"findings\":[]}"`, `""`)}}, wantClass: ClassInvalidOutput, wantID: "chatcmpl-01", wantCalls: 1},
		{name: "no choice", replies: []reply{{200, nil, `{"id":"chatcmpl-01","choices":[]}`}}, wantClass: ClassInvalidOutput, wantID: "chatcmpl-01", wantCalls: 1},
		{name: "two choices", replies: []reply{{200, nil, choice(`"choices":[`, `"choices":[{"finish_reason":"stop","message":{"content":"x"}},`)}}, wantClass: ClassInvalidOutput, wantID: "chatcmpl-01", wantCalls: 1},
		{
			name:      "insufficient quota is not retried",
			replies:   []reply{{429, nil, `{"error":{"message":"` + quotedMessage + `","type":"insufficient_quota","param":null,"code":"insufficient_quota"}}`}},
			wantClass: ClassSpendLimit, wantCalls: 1,
		},
		{
			name:      "unavailable backs off",
			replies:   []reply{{503, nil, openAIErrorBody("server_error")}},
			wantClass: ClassOverloaded, wantCalls: 3, wantWaits: []time.Duration{2 * time.Second, 8 * time.Second},
		},
		{name: "bad gateway is not retried", replies: []reply{{502, nil, "<html>"}}, wantClass: ClassOverloaded, wantCalls: 1},
		{name: "forbidden", replies: []reply{{403, nil, openAIErrorBody("permission_error")}}, wantClass: ClassAuth, wantCalls: 1},
		{name: "not found is a bad request", replies: []reply{{404, nil, openAIErrorBody("invalid_request_error")}}, wantClass: ClassBadRequest, wantCalls: 1},
		{name: "error as a string", replies: []reply{{400, nil, `{"error":"` + quotedMessage + `"}`}}, wantClass: ClassBadRequest, wantCalls: 1},
		{name: "hostile request id is dropped", replies: []reply{{400, map[string]string{"x-request-id": "req/../x"}, `{"error":{"type":"a b"}}`}}, wantClass: ClassBadRequest, wantCalls: 1},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			h := newOAHarness(t, "sk-test-key", tc.replies...)
			resp, err := h.o.Review(context.Background(), testRequest())

			checkCall(t, h.api, h.waits, h.log.String(), resp, err, tc.wantClass,
				[]any{tc.wantText, tc.wantID, tc.wantCalls, tc.wantWaits})
		})
	}
}

func TestOpenAIUsageAndLog(t *testing.T) {
	t.Parallel()

	h := newOAHarness(t, "sk-test-key", reply{200, map[string]string{"x-request-id": "req_hdr"}, oaOK})

	resp, err := h.o.Review(context.Background(), testRequest())
	if err != nil {
		t.Fatal(err)
	}

	want := Response{
		Text: contractText, RequestID: "req_hdr", Model: "gpt-5-mini-2026-08-07", StopReason: "stop",
		Usage: Usage{InputTokens: 10, OutputTokens: 5, CacheCreationTokens: 0, CacheReadTokens: 2},
	}
	if diff := cmp.Diff(want, resp); diff != "" {
		t.Errorf("response (-want +got):\n%s", diff)
	}

	var line map[string]any
	if err := json.Unmarshal(h.log.Bytes(), &line); err != nil {
		t.Fatalf("one JSON log line expected: %v: %s", err, h.log.String())
	}

	for _, k := range []string{"time", "level", "msg", "duration"} {
		delete(line, k)
	}

	wantLine := map[string]any{
		"model": "gpt-5-mini", "request_id": "req_hdr", "stop_reason": "stop",
		"input_tokens": float64(10), "output_tokens": float64(5),
		"cache_creation_input_tokens": float64(0), "cache_read_input_tokens": float64(2),
		"attempts": float64(1),
	}

	if diff := cmp.Diff(wantLine, line); diff != "" {
		t.Errorf("log line (-want +got):\n%s", diff)
	}
}

// A server that reports more cached tokens than prompt tokens, or negative
// or huge counts, does not make a count model.json refuses: each is kept in
// 0..1<<30, the range Verify accepts.
func TestOpenAIUsageClamps(t *testing.T) {
	t.Parallel()

	const most = 1 << 30

	tests := []struct {
		name string
		from string
		to   string
		want Usage
	}{
		{"cached over prompt", `"cached_tokens":2`, `"cached_tokens":50`, Usage{InputTokens: 0, OutputTokens: 5, CacheCreationTokens: 0, CacheReadTokens: 50}},
		{"negative completion", `"completion_tokens":5`, `"completion_tokens":-5`, Usage{InputTokens: 10, OutputTokens: 0, CacheCreationTokens: 0, CacheReadTokens: 2}},
		{"huge completion", `"completion_tokens":5`, `"completion_tokens":4000000000000`, Usage{InputTokens: 10, OutputTokens: most, CacheCreationTokens: 0, CacheReadTokens: 2}},
		{"huge prompt", `"prompt_tokens":12`, `"prompt_tokens":4000000000000`, Usage{InputTokens: most - 2, OutputTokens: 5, CacheCreationTokens: 0, CacheReadTokens: 2}},
		{"huge cached", `"cached_tokens":2`, `"cached_tokens":4000000000000`, Usage{InputTokens: 0, OutputTokens: 5, CacheCreationTokens: 0, CacheReadTokens: most}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			h := newOAHarness(t, "", reply{200, nil, strings.Replace(oaOK, tc.from, tc.to, 1)})

			resp, err := h.o.Review(context.Background(), testRequest())
			if err != nil {
				t.Fatal(err)
			}

			if diff := cmp.Diff(tc.want, resp.Usage); diff != "" {
				t.Errorf("usage (-want +got):\n%s", diff)
			}
		})
	}
}

func TestNewOpenAIBaseURL(t *testing.T) {
	t.Parallel()

	for in, want := range map[string]string{
		"https://api.openai.com/v1":   "https://api.openai.com/v1/chat/completions",
		"https://api.openai.com/v1/":  "https://api.openai.com/v1/chat/completions",
		"http://localhost:11434/v1":   "http://localhost:11434/v1/chat/completions",
		"http://[::1]:8080":           "http://[::1]:8080/chat/completions",
		"http://ollama.lan:11434/v1":  "",
		"https://u:p@api.openai.com":  "",
		"https://api.openai.com/v1?":  "",
		"https://api.openai.com/v1//": "",
		"http://localhost:0/v1":       "",
		"":                            "",
	} {
		o, err := NewOpenAI(in, "k", "m", nil)

		switch {
		case want == "" && !errors.Is(err, ErrBaseURL):
			t.Errorf("NewOpenAI(%q) err = %v, want ErrBaseURL", in, err)
		case want != "" && (err != nil || o.url != want):
			t.Errorf("NewOpenAI(%q) = %v, %v, want url %s", in, o, err, want)
		}
	}
}

func TestOpenAINoProxyNoRedirect(t *testing.T) {
	t.Parallel()

	o, err := NewOpenAI("https://api.openai.com/v1", "k", "m", nil)
	if err != nil {
		t.Fatal(err)
	}

	tr, ok := o.http.Transport.(*http.Transport)
	if !ok || tr.Proxy != nil || o.http.Jar != nil || o.http.CheckRedirect == nil {
		t.Errorf("client %+v has a proxy, a jar or follows redirects", o.http)
	}
}
