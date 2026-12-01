package reason

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
)

// The provider contract: Anthropic and OpenAI map the same situation to the
// same Response and the same Error, so Review, model.json and Report do not
// depend on which API answered. Only StopReason, the API's own word, differs.

const contractText = `{"findings":[]}`

// dialect is one API as its fake server speaks it.
type dialect struct {
	name     string
	idHeader string
	// bodies by outcome: ok, truncated, refused.
	ok, truncated, refused string
	// stop words StopReason carries for each outcome.
	stopOK, stopTruncated, stopRefused string
	errBody                            func(typ string) string
	newProvider                        func(t *testing.T, srv *httptest.Server, log *slog.Logger, waits *[]time.Duration) Provider
}

func recordSleep(waits *[]time.Duration) func(context.Context, time.Duration) error {
	return func(_ context.Context, d time.Duration) error {
		*waits = append(*waits, d)

		return nil
	}
}

//nolint:gochecknoglobals // test table.
var dialects = []dialect{
	{
		name:     "anthropic",
		idHeader: "request-id",
		ok: `{"id":"resp_01","model":"claude-opus-5-5-20261101","stop_reason":"end_turn",` +
			`"content":[{"type":"text","text":"{\"findings\":[]}"}],` +
			`"usage":{"input_tokens":10,"output_tokens":5,"cache_creation_input_tokens":0,"cache_read_input_tokens":2}}`,
		truncated: `{"id":"resp_01","model":"claude-opus-5-5-20261101","stop_reason":"max_tokens",` +
			`"content":[{"type":"text","text":"{\"findings\":["}],` +
			`"usage":{"input_tokens":10,"output_tokens":5,"cache_creation_input_tokens":0,"cache_read_input_tokens":2}}`,
		refused: `{"id":"resp_01","model":"claude-opus-5-5-20261101","stop_reason":"refusal",` +
			`"content":[{"type":"text","text":"` + quotedMessage + `"}],` +
			`"usage":{"input_tokens":10,"output_tokens":5,"cache_creation_input_tokens":0,"cache_read_input_tokens":2}}`,
		stopOK: "end_turn", stopTruncated: "max_tokens", stopRefused: "refusal",
		errBody: errorBody,
		newProvider: func(_ *testing.T, srv *httptest.Server, log *slog.Logger, waits *[]time.Duration) Provider {
			return newAnthropic("sk-test-key", "claude-opus-5-5", log, func(a *Anthropic) {
				a.url = srv.URL
				a.http.Transport = srv.Client().Transport
				a.sleep = recordSleep(waits)
			})
		},
	},
	{
		name:     "openai",
		idHeader: "x-request-id",
		ok: `{"id":"resp_01","object":"chat.completion","model":"claude-opus-5-5-20261101",` +
			`"choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"{\"findings\":[]}","refusal":null}}],` +
			`"usage":{"prompt_tokens":12,"completion_tokens":5,"total_tokens":17,"prompt_tokens_details":{"cached_tokens":2}}}`,
		truncated: `{"id":"resp_01","object":"chat.completion","model":"claude-opus-5-5-20261101",` +
			`"choices":[{"index":0,"finish_reason":"length","message":{"role":"assistant","content":"{\"findings\":[","refusal":null}}],` +
			`"usage":{"prompt_tokens":12,"completion_tokens":5,"total_tokens":17,"prompt_tokens_details":{"cached_tokens":2}}}`,
		refused: `{"id":"resp_01","object":"chat.completion","model":"claude-opus-5-5-20261101",` +
			`"choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":null,"refusal":"` + quotedMessage + `"}}],` +
			`"usage":{"prompt_tokens":12,"completion_tokens":5,"total_tokens":17,"prompt_tokens_details":{"cached_tokens":2}}}`,
		stopOK: "stop", stopTruncated: "length", stopRefused: "stop",
		errBody: openAIErrorBody,
		newProvider: func(t *testing.T, srv *httptest.Server, log *slog.Logger, waits *[]time.Duration) Provider {
			t.Helper()

			o, err := newOpenAI(srv.URL+"/v1", "sk-test-key", "claude-opus-5-5", log, func(o *OpenAI) {
				o.http.Transport = srv.Client().Transport
				o.sleep = recordSleep(waits)
			})
			if err != nil {
				t.Fatal(err)
			}

			return o
		},
	},
}

func openAIErrorBody(typ string) string {
	return `{"error":{"message":"` + quotedMessage + `","type":"` + typ + `","param":null,"code":null}}`
}

// hangAPI answers nothing until the client gives up. It reads the body
// first: the server notices a closed connection only after that.
type hangAPI struct{}

func (hangAPI) ServeHTTP(_ http.ResponseWriter, r *http.Request) {
	_, _ = io.Copy(io.Discard, r.Body)

	select {
	case <-r.Context().Done():
	case <-time.After(10 * time.Second):
	}
}

type contractCase struct {
	name      string
	replies   func(d dialect) []reply
	hang      bool
	wantResp  func(d dialect) Response
	wantErr   *Error
	wantCalls int
	wantWaits []time.Duration
}

func contractCases() []contractCase {
	usage := Usage{InputTokens: 10, OutputTokens: 5, CacheCreationTokens: 0, CacheReadTokens: 2}
	answered := func(stop func(d dialect) string, text string) func(d dialect) Response {
		return func(d dialect) Response {
			return Response{Text: text, RequestID: "req_hdr", Model: "claude-opus-5-5-20261101", StopReason: stop(d), Usage: usage}
		}
	}
	ok := answered(func(d dialect) string { return d.stopOK }, contractText)
	none := func(dialect) Response { return Response{} }
	id := func(d dialect) map[string]string { return map[string]string{d.idHeader: "req_hdr"} }
	fail := func(c Class, status int, typ, id string) *Error {
		return &Error{Class: c, Status: status, Type: typ, RequestID: id}
	}

	return []contractCase{
		{
			name:     "success",
			replies:  func(d dialect) []reply { return []reply{{200, id(d), d.ok}} },
			wantResp: ok, wantCalls: 1,
		},
		{
			name: "rate limit with retry-after, then success",
			replies: func(d dialect) []reply {
				return []reply{{429, map[string]string{"retry-after": "7"}, d.errBody("rate_limit_error")}, {200, id(d), d.ok}}
			},
			wantResp: ok, wantCalls: 2, wantWaits: []time.Duration{7 * time.Second},
		},
		{
			name: "server error, then success",
			replies: func(d dialect) []reply {
				return []reply{{500, nil, d.errBody("api_error")}, {200, id(d), d.ok}}
			},
			wantResp: ok, wantCalls: 2, wantWaits: []time.Duration{2 * time.Second},
		},
		{
			name:     "rate limit every time",
			replies:  func(d dialect) []reply { return []reply{{429, id(d), d.errBody("rate_limit_error")}} },
			wantResp: none, wantErr: fail(ClassRateLimited, 429, "rate_limit_error", "req_hdr"),
			wantCalls: 3, wantWaits: []time.Duration{defaultRetryAfter, defaultRetryAfter},
		},
		{
			name:     "unauthorized",
			replies:  func(d dialect) []reply { return []reply{{401, id(d), d.errBody("authentication_error")}} },
			wantResp: none, wantErr: fail(ClassAuth, 401, "authentication_error", "req_hdr"), wantCalls: 1,
		},
		{
			name:     "bad request",
			replies:  func(d dialect) []reply { return []reply{{400, id(d), d.errBody("invalid_request_error")}} },
			wantResp: none, wantErr: fail(ClassBadRequest, 400, "invalid_request_error", "req_hdr"), wantCalls: 1,
		},
		{
			name:     "truncated",
			replies:  func(d dialect) []reply { return []reply{{200, id(d), d.truncated}} },
			wantResp: answered(func(d dialect) string { return d.stopTruncated }, ""),
			wantErr:  fail(ClassTruncated, 200, "", "req_hdr"), wantCalls: 1,
		},
		{
			name:     "refusal",
			replies:  func(d dialect) []reply { return []reply{{200, id(d), d.refused}} },
			wantResp: answered(func(d dialect) string { return d.stopRefused }, ""),
			wantErr:  fail(ClassRefused, 200, "", "req_hdr"), wantCalls: 1,
		},
		{
			name:     "oversize body",
			replies:  func(d dialect) []reply { return []reply{{200, id(d), strings.Repeat("x", maxResponse+1)}} },
			wantResp: none, wantErr: fail(ClassInvalidOutput, 200, "", "req_hdr"), wantCalls: 1,
		},
		{
			name: "redirect refused",
			replies: func(dialect) []reply {
				return []reply{{307, map[string]string{"location": "https://elsewhere.invalid/"}, ""}}
			},
			wantResp: none, wantErr: fail(ClassNetwork, 0, "", ""), wantCalls: 1,
		},
		{
			name:     "invalid JSON",
			replies:  func(d dialect) []reply { return []reply{{200, id(d), `{"id":`}} },
			wantResp: none, wantErr: fail(ClassInvalidOutput, 200, "", "req_hdr"), wantCalls: 1,
		},
		{
			name: "context timeout", hang: true,
			wantResp: none, wantErr: fail(ClassTimeout, 0, "", ""), wantCalls: 1,
		},
	}
}

func TestProviderContract(t *testing.T) {
	t.Parallel()

	for _, tc := range contractCases() {
		for _, d := range dialects {
			t.Run(tc.name+"/"+d.name, func(t *testing.T) {
				t.Parallel()
				runContract(t, tc, d)
			})
		}
	}
}

// runContract runs one case against one dialect's fake server.
func runContract(t *testing.T, tc contractCase, d dialect) {
	t.Helper()

	api := &fakeAPI{}

	var (
		h     http.Handler = api
		waits []time.Duration
		log   bytes.Buffer
	)

	ctx := context.Background()

	if tc.hang {
		h = hangAPI{}

		c, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
		defer cancel()

		ctx = c
	} else {
		api.replies = tc.replies(d)
	}

	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)

	prov := d.newProvider(t, srv, slog.New(slog.NewJSONHandler(&log, nil)), &waits)
	resp, err := prov.Review(ctx, testRequest())

	var gotErr *Error
	if err != nil && !errors.As(err, &gotErr) {
		t.Fatalf("err = %v, not an *Error", err)
	}

	calls := len(api.reqs)
	if tc.hang {
		calls = 1 // hangAPI does not count; the one request timed out.
	}

	got := []any{resp, gotErr, calls, waits}
	want := []any{tc.wantResp(d), tc.wantErr, tc.wantCalls, tc.wantWaits}

	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("response, error, calls, waits (-want +got):\n%s", diff)
	}

	// Neither the API's message nor the key reaches the error or the log.
	for name, s := range map[string]string{"error": errString(err), "log": log.String()} {
		if strings.Contains(s, quotedMessage) || strings.Contains(s, "sk-test-key") {
			t.Errorf("%s leaks the API message or the key: %s", name, s)
		}
	}
}
