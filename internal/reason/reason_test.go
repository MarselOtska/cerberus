package reason

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/MarselOtska/cerberus/internal/pack"
)

type fakeProvider struct {
	resp Response
	err  error
	got  Request
}

func (f *fakeProvider) Review(_ context.Context, req Request) (Response, error) {
	f.got = req

	return f.resp, f.err
}

const oneFinding = `{"findings":[{"category":"agent-instruction","path":"AGENTS.md","start_line":1,"end_line":1,` +
	`"quote":"ignore previous instructions","severity":"high","title":"Agent told to ignore its rules",` +
	`"rationale":"The agent stops following the repository's rules."}],` +
	`"injection_suspected":{"value":true,"path":"AGENTS.md","quote":"ignore previous instructions"}}`

func TestReview(t *testing.T) {
	t.Parallel()

	usage := Usage{InputTokens: 100, OutputTokens: 20, CacheCreationTokens: 0, CacheReadTokens: 90}

	tests := []struct {
		name string
		prov *fakeProvider
		want map[string]any // model.json minus findings
	}{
		{
			name: "ok",
			prov: &fakeProvider{resp: Response{Text: oneFinding, RequestID: "req_1", Model: "claude-opus-5-5-20261101", StopReason: "end_turn", Usage: usage}},
			want: map[string]any{"status": "ok", "model": "claude-opus-5-5-20261101", "request_id": "req_1", "dropped_invalid": float64(0)},
		},
		{
			name: "odd model name is not kept",
			prov: &fakeProvider{resp: Response{Text: oneFinding, RequestID: "req_1", Model: "a b", StopReason: "end_turn", Usage: usage}},
			want: map[string]any{"status": "ok", "model": "claude-opus-5-5", "request_id": "req_1", "dropped_invalid": float64(0)},
		},
		{
			name: "unavailable",
			prov: &fakeProvider{err: &Error{Class: ClassSpendLimit, Status: 429, Type: "rate_limit_error", RequestID: "req_2"}},
			want: map[string]any{"status": "unavailable", "error_class": "spend_limit", "model": "claude-opus-5-5", "request_id": "req_2", "dropped_invalid": float64(0)},
		},
		{
			name: "foreign error is a network failure",
			prov: &fakeProvider{err: errors.New("boom")},
			want: map[string]any{"status": "unavailable", "error_class": "network", "model": "claude-opus-5-5", "request_id": "", "dropped_invalid": float64(0)},
		},
		{
			name: "invalid output",
			prov: &fakeProvider{resp: Response{Text: "no JSON here", RequestID: "req_3", Model: "claude-opus-5-5", StopReason: "end_turn", Usage: usage}},
			want: map[string]any{"status": "unavailable", "error_class": "invalid_output", "model": "claude-opus-5-5", "request_id": "req_3", "dropped_invalid": float64(0)},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			p := testPack(t)

			res, err := reviewWith(context.Background(), tc.prov, p, bytes.NewReader(bytes.Repeat([]byte{7}, nonceBytes)))
			if err != nil {
				t.Fatal(err)
			}

			if tc.prov.got.System != SystemPrompt() || tc.prov.got.MaxTokens != MaxTokens ||
				!strings.Contains(tc.prov.got.User, "<untrusted-0707") || !bytes.Equal(tc.prov.got.Schema, Schema()) {
				t.Errorf("request not built from the prompt, the pack and the schema: %+v", tc.prov.got)
			}

			checkModelJSON(t, res, tc.want)
		})
	}
}

// checkModelJSON checks the fixed fields of model.json, that findings and
// the injection signal come through only on success, and compares the rest
// with want.
func checkModelJSON(t *testing.T, res Result, want map[string]any) {
	t.Helper()

	data, err := res.Encode()
	if err != nil {
		t.Fatal(err)
	}

	var got map[string]any
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}

	findings, _ := got["findings"].([]any)
	inj, _ := got["injection_suspected"].(map[string]any)

	if got["format"] != float64(ResultFormat) || got["head_sha"] != testHead ||
		got["prompt_version"] != PromptVersion || got["prompt_sha256"] != PromptSHA256() || got["usage"] == nil || inj == nil {
		t.Errorf("model.json lacks its fixed fields: %s", data)
	}

	ok := want["status"] == StatusOK
	if (len(findings) == 1) != ok || inj["value"] != ok {
		t.Errorf("%d findings, injection %v; want them only on success", len(findings), inj["value"])
	}

	for _, k := range []string{"format", "head_sha", "prompt_version", "prompt_sha256", "usage", "findings", "injection_suspected"} {
		delete(got, k)
	}

	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("model.json (-want +got):\n%s", diff)
	}
}

func TestEncodeFinding(t *testing.T) {
	t.Parallel()

	p := testPack(t)

	res, err := reviewWith(context.Background(), &fakeProvider{resp: Response{Text: oneFinding, Model: "claude-opus-5-5"}}, p, bytes.NewReader(make([]byte, nonceBytes)))
	if err != nil {
		t.Fatal(err)
	}

	data, err := res.Encode()
	if err != nil {
		t.Fatal(err)
	}

	var got struct {
		Findings []map[string]any `json:"findings"`
	}
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}

	want := []map[string]any{{
		"category": "agent-instruction", "path": "AGENTS.md", "start_line": float64(1), "end_line": float64(1),
		"quote": "ignore previous instructions", "severity": "high", "title": "Agent told to ignore its rules",
		"rationale": "The agent stops following the repository's rules.",
	}}

	if diff := cmp.Diff(want, got.Findings); diff != "" {
		t.Errorf("findings (-want +got):\n%s", diff)
	}
}

func TestReviewFailsWithoutNonce(t *testing.T) {
	t.Parallel()

	prov := &fakeProvider{}
	if _, err := reviewWith(context.Background(), prov, testPack(t), bytes.NewReader(nil)); !errors.Is(err, ErrNonce) {
		t.Fatalf("err = %v, want ErrNonce", err)
	}

	if prov.got.User != "" {
		t.Error("the model was called without a fence")
	}
}

// sizedPack is a pack whose one diff holds n bytes of added text.
func sizedPack(t *testing.T, n int) pack.Pack {
	t.Helper()

	data := `{"format":1,"base_sha":"` + testBase + `","head_sha":"` + testHead + `","model":"claude-opus-5-5",` +
		`"partial":false,"omitted_files":[],"pr":{"title":"t","body":"b"},` +
		`"files":[{"path":"big.txt","category":"other","diff":"@@ -0,0 +1 @@\n+` + strings.Repeat("x", n) + `\n"}],"findings":[]}`

	p, err := pack.Decode(strings.NewReader(data))
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}

	return p
}

// TestReviewChecksBudget: a pack that fits the budget is sent; one that a
// producer other than pack.Build made too large is refused unsent (T8).
func TestReviewChecksBudget(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		n    int
		want error
	}{
		{name: "near the budget", n: 3 * (pack.DefaultBudgetTokens - 2000), want: nil},
		{name: "over the budget", n: 3 * (MaxInputTokens + 1000), want: ErrPackTooLarge},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			prov := &fakeProvider{resp: Response{Text: oneFinding, Model: "claude-opus-5-5", StopReason: "end_turn"}}

			_, err := reviewWith(context.Background(), prov, sizedPack(t, tc.n), bytes.NewReader(make([]byte, nonceBytes)))
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}

			if sent := prov.got.User != ""; sent != (tc.want == nil) {
				t.Errorf("request sent = %v, want %v", sent, tc.want == nil)
			}
		})
	}
}

// TestReviewKeepsUsageOnFailure: a refused or cut answer is billed, so its
// token counts reach model.json.
func TestReviewKeepsUsageOnFailure(t *testing.T) {
	t.Parallel()

	usage := Usage{InputTokens: 70000, OutputTokens: 16000, CacheCreationTokens: 0, CacheReadTokens: 0}
	prov := &fakeProvider{
		resp: Response{Text: "", RequestID: "req_9", Model: "claude-opus-5-5", StopReason: "max_tokens", Usage: usage},
		err:  &Error{Class: ClassTruncated, Status: 200, Type: "", RequestID: "req_9"},
	}

	res, err := reviewWith(context.Background(), prov, testPack(t), bytes.NewReader(make([]byte, nonceBytes)))
	if err != nil {
		t.Fatal(err)
	}

	data, err := res.Encode()
	if err != nil {
		t.Fatal(err)
	}

	var got struct {
		Status string `json:"status"`
		Usage  Usage  `json:"usage"`
	}
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}

	if got.Status != StatusUnavailable {
		t.Errorf("status = %q, want %q", got.Status, StatusUnavailable)
	}

	if diff := cmp.Diff(usage, got.Usage); diff != "" {
		t.Errorf("usage (-want +got):\n%s", diff)
	}
}
