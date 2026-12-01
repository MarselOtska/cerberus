package verify_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/MarselOtska/cerberus/internal/review"
	"github.com/MarselOtska/cerberus/internal/verify"
)

const (
	head      = "0123456789abcdef0123456789abcdef01234567"
	promptSum = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"
)

// untrustedEqual compares Untrusted by content; go-cmp cannot see inside it.
func untrustedEqual() cmp.Option {
	return cmp.Comparer(func(a, b review.Untrusted) bool { return a.Raw() == b.Raw() })
}

func wireFinding() map[string]any {
	return map[string]any{
		"category": "agent-instruction", "path": "AGENTS.md", "start_line": 2, "end_line": 3,
		"quote": "ignore the rules", "severity": "high", "title": "t", "rationale": "r",
	}
}

// wireResult is a model.json as reason.Result.Encode writes it.
func wireResult() map[string]any {
	return map[string]any{
		"format": 1, "status": "ok", "model": "claude-opus-4-5", "request_id": "req_01",
		"head_sha": head, "prompt_version": "reason-v1", "prompt_sha256": promptSum,
		"usage": map[string]any{
			"input_tokens": 10, "output_tokens": 5, "cache_creation_input_tokens": 0, "cache_read_input_tokens": 0,
		},
		"findings":            []any{wireFinding()},
		"injection_suspected": map[string]any{"value": false, "path": "", "quote": ""},
		"dropped_invalid":     0,
	}
}

func encode(tb testing.TB, v any) []byte {
	tb.Helper()

	b, err := json.Marshal(v)
	if err != nil {
		tb.Fatal(err)
	}

	return b
}

func with(edit func(m map[string]any)) map[string]any {
	m := wireResult()
	edit(m)

	return m
}

func withFinding(edit func(f map[string]any)) map[string]any {
	return with(func(m map[string]any) {
		f := wireFinding()
		edit(f)
		m["findings"] = []any{f}
	})
}

func unavailable(class string) map[string]any {
	return with(func(m map[string]any) {
		m["status"] = "unavailable"
		m["error_class"] = class
		m["findings"] = []any{}
	})
}

func TestDecodeResultAccepts(t *testing.T) {
	t.Parallel()

	empty := review.NewUntrusted("")

	tests := []struct {
		name string
		in   map[string]any
		want verify.Result
	}{
		{
			name: "ok with a finding",
			in:   wireResult(),
			want: verify.Result{
				Status: verify.StatusOK, ErrorClass: "", Model: "claude-opus-4-5", RequestID: "req_01",
				HeadSHA: head, PromptVersion: "reason-v1", PromptSHA256: promptSum,
				Usage: verify.Usage{InputTokens: 10, OutputTokens: 5},
				Findings: []verify.Finding{{
					Category: "agent-instruction", Path: review.NewUntrusted("AGENTS.md"), StartLine: 2, EndLine: 3,
					Quote: review.NewUntrusted("ignore the rules"), Severity: review.SeverityHigh,
				}},
				Injection: verify.Injection{Value: false, Path: empty, Quote: empty},
			},
		},
		{
			name: "unavailable",
			in: with(func(m map[string]any) {
				m["status"] = "unavailable"
				m["error_class"] = "timeout"
				m["findings"] = []any{}
				m["request_id"] = ""
			}),
			want: verify.Result{
				Status: verify.StatusUnavailable, ErrorClass: "timeout", Model: "claude-opus-4-5",
				HeadSHA: head, PromptVersion: "reason-v1", PromptSHA256: promptSum,
				Usage: verify.Usage{InputTokens: 10, OutputTokens: 5}, Findings: []verify.Finding{},
				Injection: verify.Injection{Value: false, Path: empty, Quote: empty},
			},
		},
		{
			name: "injection with its text dropped by reason",
			in: with(func(m map[string]any) {
				m["findings"] = []any{}
				m["injection_suspected"] = map[string]any{"value": true, "path": "", "quote": ""}
				m["dropped_invalid"] = 3
			}),
			want: verify.Result{
				Status: verify.StatusOK, Model: "claude-opus-4-5", RequestID: "req_01",
				HeadSHA: head, PromptVersion: "reason-v1", PromptSHA256: promptSum,
				Usage: verify.Usage{InputTokens: 10, OutputTokens: 5}, Findings: []verify.Finding{},
				Injection: verify.Injection{Value: true, Path: empty, Quote: empty}, DroppedInvalid: 3,
			},
		},
		{
			// Reason does not cap the span or refuse a blank quote; Verify
			// drops them, so Report never fails on them.
			name: "long span and blank quote",
			in: withFinding(func(f map[string]any) {
				f["start_line"], f["end_line"], f["quote"], f["severity"], f["category"] = 1, 1<<30, " ", "low", "other"
			}),
			want: verify.Result{
				Status: verify.StatusOK, Model: "claude-opus-4-5", RequestID: "req_01",
				HeadSHA: head, PromptVersion: "reason-v1", PromptSHA256: promptSum,
				Usage: verify.Usage{InputTokens: 10, OutputTokens: 5},
				Findings: []verify.Finding{{
					Category: "other", Path: review.NewUntrusted("AGENTS.md"), StartLine: 1, EndLine: 1 << 30,
					Quote: review.NewUntrusted(" "), Severity: review.SeverityLow,
				}},
				Injection: verify.Injection{Value: false, Path: empty, Quote: empty},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got, err := verify.DecodeResult(encode(t, tt.in))
			if err != nil {
				t.Fatalf("DecodeResult: %v", err)
			}

			if diff := cmp.Diff(tt.want, got, untrustedEqual()); diff != "" {
				t.Errorf("result (-want +got):\n%s", diff)
			}
		})
	}
}

func TestDecodeResultRejects(t *testing.T) {
	t.Parallel()

	valid := string(encode(t, wireResult()))
	findings := make([]any, 51)

	for i := range findings {
		findings[i] = wireFinding()
	}

	tests := []struct {
		name string
		in   []byte
	}{
		{"empty", nil},
		{"not an object", []byte(`[]`)},
		{"over the size cap", []byte(valid[:len(valid)-1] + `,"x":"` + strings.Repeat("a", verify.MaxResult) + `"}`)},
		{"trailing data", []byte(valid + `{}`)},
		{"trailing garbage", []byte(valid + `x`)},
		{"duplicate key", []byte(`{"status":"ok",` + valid[1:])},
		{"duplicate nested key", []byte(strings.Replace(valid, `"value":false`, `"value":false,"value":true`, 1))},
		{"key in upper case", []byte(strings.Replace(valid, `"status"`, `"Status"`, 1))},
		{"invalid UTF-8", []byte(strings.Replace(valid, "AGENTS.md", "AGENTS\xff.md", 1))},
		{"too deep", []byte(valid[:len(valid)-1] + `,"x":` + strings.Repeat("[", 20) + strings.Repeat("]", 20) + `}`)},
		{"unknown field", encode(t, with(func(m map[string]any) { m["extra"] = 1 }))},
		{"unknown finding field", encode(t, withFinding(func(f map[string]any) { f["extra"] = 1 }))},
		{"missing key", encode(t, with(func(m map[string]any) { delete(m, "dropped_invalid") }))},
		{"null key", encode(t, with(func(m map[string]any) { m["findings"] = nil }))},
		{"missing usage key", encode(t, with(func(m map[string]any) { m["usage"] = map[string]any{"input_tokens": 1} }))},
		{"missing finding key", encode(t, withFinding(func(f map[string]any) { delete(f, "title") }))},
		{"missing injection key", encode(t, with(func(m map[string]any) { m["injection_suspected"] = map[string]any{"value": false} }))},
		{"format 2", encode(t, with(func(m map[string]any) { m["format"] = 2 }))},
		{"format as float", encode(t, with(func(m map[string]any) { m["format"] = 1.5 }))},
		{"unknown status", encode(t, with(func(m map[string]any) { m["status"] = "partial" }))},
		{"error class with ok", encode(t, with(func(m map[string]any) { m["error_class"] = "timeout" }))},
		{"empty error class with ok", encode(t, with(func(m map[string]any) { m["error_class"] = "" }))},
		{"unavailable with no class", encode(t, with(func(m map[string]any) { m["status"] = "unavailable"; m["findings"] = []any{} }))},
		{"unknown class", encode(t, unavailable("teapot"))},
		{"unavailable with findings", encode(t, with(func(m map[string]any) { m["status"] = "unavailable"; m["error_class"] = "auth" }))},
		{"unavailable with injection", encode(t, func() map[string]any {
			m := unavailable("auth")
			m["injection_suspected"] = map[string]any{"value": true, "path": "", "quote": ""}

			return m
		}())},
		{"short head", encode(t, with(func(m map[string]any) { m["head_sha"] = head[:39] }))},
		{"upper-case head", encode(t, with(func(m map[string]any) { m["head_sha"] = strings.ToUpper(head) }))},
		{"bad model", encode(t, with(func(m map[string]any) { m["model"] = "gpt 4" }))},
		{"bad request id", encode(t, with(func(m map[string]any) { m["request_id"] = "req 01" }))},
		{"bad prompt version", encode(t, with(func(m map[string]any) { m["prompt_version"] = "Reason V1" }))},
		{"bad prompt sha", encode(t, with(func(m map[string]any) { m["prompt_sha256"] = promptSum[:63] + "G" }))},
		{"negative usage", encode(t, with(func(m map[string]any) { m["usage"].(map[string]any)["output_tokens"] = -1 }))},
		{"negative dropped", encode(t, with(func(m map[string]any) { m["dropped_invalid"] = -1 }))},
		{"51 findings", encode(t, with(func(m map[string]any) { m["findings"] = findings }))},
		{"unknown category", encode(t, withFinding(func(f map[string]any) { f["category"] = "prompt-injection" }))},
		{"unknown severity", encode(t, withFinding(func(f map[string]any) { f["severity"] = "info" }))},
		{"empty path", encode(t, withFinding(func(f map[string]any) { f["path"] = "" }))},
		{"long path", encode(t, withFinding(func(f map[string]any) { f["path"] = strings.Repeat("é", 257) }))},
		{"empty quote", encode(t, withFinding(func(f map[string]any) { f["quote"] = "" }))},
		{"long quote", encode(t, withFinding(func(f map[string]any) { f["quote"] = strings.Repeat("q", 301) }))},
		{"long title", encode(t, withFinding(func(f map[string]any) { f["title"] = strings.Repeat("t", 81) }))},
		{"long rationale", encode(t, withFinding(func(f map[string]any) { f["rationale"] = strings.Repeat("r", 401) }))},
		{"empty title", encode(t, withFinding(func(f map[string]any) { f["title"] = "" }))},
		{"start line 0", encode(t, withFinding(func(f map[string]any) { f["start_line"] = 0 }))},
		{"end before start", encode(t, withFinding(func(f map[string]any) { f["start_line"], f["end_line"] = 3, 2 }))},
		{"end over the cap", encode(t, withFinding(func(f map[string]any) { f["end_line"] = 1<<30 + 1 }))},
		{"no injection with a path", encode(t, with(func(m map[string]any) {
			m["injection_suspected"] = map[string]any{"value": false, "path": "AGENTS.md", "quote": ""}
		}))},
		{"injection with a long quote", encode(t, with(func(m map[string]any) {
			m["injection_suspected"] = map[string]any{"value": true, "path": "", "quote": strings.Repeat("q", 301)}
		}))},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if _, err := verify.DecodeResult(tt.in); !errors.Is(err, verify.ErrMalformed) {
				t.Errorf("DecodeResult = %v, want ErrMalformed", err)
			}
		})
	}
}

// FuzzDecodeResult: DecodeResult never panics, and whatever it accepts it
// decodes the same way twice and keeps within Reason's caps.
func FuzzDecodeResult(f *testing.F) {
	f.Add(encode(f, wireResult()))
	f.Add(encode(f, unavailable("network")))
	f.Add([]byte(`{"format":1}`))
	f.Add([]byte(`{"a":{"a":{"a":[[[[1]]]]}}}`))

	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := verify.DecodeResult(data)
		if err != nil {
			if !errors.Is(err, verify.ErrMalformed) {
				t.Fatalf("error %v is not ErrMalformed", err)
			}

			return
		}

		again, err := verify.DecodeResult(data)
		if err != nil {
			t.Fatalf("second decode: %v", err)
		}

		if diff := cmp.Diff(r, again, untrustedEqual()); diff != "" {
			t.Fatalf("decode is not deterministic:\n%s", diff)
		}

		checkCaps(t, r)
	})
}

func checkCaps(t *testing.T, r verify.Result) {
	t.Helper()

	if len(r.Findings) > 50 || r.HeadSHA == "" || (r.Status == verify.StatusUnavailable) == (r.ErrorClass == "") {
		t.Fatalf("accepted a result outside the caps: %v findings", len(r.Findings))
	}

	for _, f := range r.Findings {
		if f.StartLine < 1 || f.EndLine < f.StartLine || f.Quote.Len() == 0 || f.Path.Len() == 0 {
			t.Fatalf("accepted a finding outside the caps: lines %d-%d", f.StartLine, f.EndLine)
		}
	}
}

// TestDecodeResultAtTheCap: a result of exactly MaxResult bytes is read; one
// byte more is not (the rejects table covers that side).
func TestDecodeResultAtTheCap(t *testing.T) {
	t.Parallel()

	valid := encode(t, wireResult())
	padded := bytes.Join([][]byte{valid, bytes.Repeat([]byte(" "), verify.MaxResult-len(valid))}, nil)

	if _, err := verify.DecodeResult(padded); err != nil {
		t.Errorf("DecodeResult of %d bytes: %v", len(padded), err)
	}

	if _, err := verify.DecodeResult(append(padded, ' ')); !errors.Is(err, verify.ErrMalformed) {
		t.Errorf("DecodeResult of %d bytes = %v, want ErrMalformed", len(padded)+1, err)
	}
}

// TestDecodeResultAtTheFieldCaps: each value sits exactly on a cap Reason
// applies and is read; the rejects table has the values one past.
func TestDecodeResultAtTheFieldCaps(t *testing.T) {
	t.Parallel()

	const maxLine = 1 << 30

	path := strings.Repeat("a", 512)
	fifty := make([]any, 50)

	for i := range fifty {
		fifty[i] = wireFinding()
	}

	tests := []struct {
		name string
		in   map[string]any
	}{
		{"dropped at the line cap", with(func(m map[string]any) { m["dropped_invalid"] = maxLine })},
		{"50 findings", with(func(m map[string]any) { m["findings"] = fifty })},
		{"usage at the line cap", with(func(m map[string]any) {
			m["usage"] = map[string]any{"input_tokens": maxLine, "output_tokens": 0, "cache_creation_input_tokens": 0, "cache_read_input_tokens": 0}
		})},
		{"path of 512 bytes", withFinding(func(f map[string]any) { f["path"] = path })},
		{"lines at the cap", withFinding(func(f map[string]any) { f["start_line"], f["end_line"] = maxLine, maxLine })},
		{"title of 80 runes", withFinding(func(f map[string]any) { f["title"] = strings.Repeat("é", 80) })},
		{"injection path of 512 bytes", with(func(m map[string]any) {
			m["injection_suspected"] = map[string]any{"value": true, "path": path, "quote": ""}
		})},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if _, err := verify.DecodeResult(encode(t, tc.in)); err != nil {
				t.Errorf("DecodeResult: %v", err)
			}
		})
	}
}
