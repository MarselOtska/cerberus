package pack

import (
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// validOpenAI is valid for a local Ollama.
func validOpenAI() string {
	return strings.Replace(strings.Replace(valid, "claude-opus-5-5", "qwen2.5-coder:32b-instruct-q4_K_M", 1),
		`"partial"`, `"provider":"openai","base_url":"http://localhost:11434/v1","partial"`, 1)
}

func TestDecodeOpenAI(t *testing.T) {
	t.Parallel()

	p, err := Decode(strings.NewReader(validOpenAI()))
	if err != nil {
		t.Fatal(err)
	}

	got := [3]string{p.Provider, p.BaseURL, p.Model}
	want := [3]string{ProviderOpenAI, "http://localhost:11434/v1", "qwen2.5-coder:32b-instruct-q4_K_M"}

	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("provider, base url, model (-want +got):\n%s", diff)
	}

	data, err := p.Encode()
	if err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(string(data), `"provider":"openai","base_url":"http://localhost:11434/v1"`) {
		t.Errorf("Encode dropped the endpoint: %s", data)
	}
}

// An Anthropic pack carries neither key, so it is the bytes it was before
// either existed.
func TestEncodeAnthropicHasNoEndpoint(t *testing.T) {
	t.Parallel()

	p, err := Decode(strings.NewReader(valid))
	if err != nil {
		t.Fatal(err)
	}

	data, err := p.Encode()
	if err != nil {
		t.Fatal(err)
	}

	if strings.Contains(string(data), "provider") || strings.Contains(string(data), "base_url") {
		t.Errorf("an Anthropic pack names an endpoint: %s", data)
	}
}

func TestValidBaseURL(t *testing.T) {
	t.Parallel()

	for s, want := range map[string]bool{
		"https://api.openai.com/v1":                               true,
		"https://generativelanguage.googleapis.com/v1beta/openai": true,
		"https://vllm.internal.example:8443/v1/":                  true,
		"https://[2001:db8::1]/v1":                                true,
		"http://localhost:11434/v1":                               true,
		"http://127.0.0.1:11434/v1":                               true,
		"http://[::1]:11434/v1":                                   true,
		"http://localhost":                                        true,
		"http://localhost:1/v1":                                   true,
		"http://localhost:65535/v1":                               true,
		"http://localhost:0/v1":                                   false,
		"http://localhost:65536/v1":                               false,
		"https://api.openai.com:99999/v1":                         false,
		"https://api.openai.com/v1//":                             false,
		"https://api.openai.com//":                                false,
		"https://" + strings.Repeat("a", MaxBaseURL-8):            true,
		"https://" + strings.Repeat("a", MaxBaseURL-7):            false,
		"":                                     false,
		"http://ollama.internal:11434/v1":      false,
		"http://127.0.0.2:11434/v1":            false,
		"http://LOCALHOST:11434/v1":            false,
		"http://localhost.:11434/v1":           false,
		"http://localhost.attacker.example/v1": false,
		"http://0.0.0.0:11434/v1":              false,
		"http://[::ffff:127.0.0.1]/v1":         false,
		"ftp://localhost/v1":                   false,
		"file:///etc/passwd":                   false,
		"https://user:pass@api.openai.com/v1":  false,
		"https://user@api.openai.com/v1":       false,
		"https://api.openai.com/v1?key=x":      false,
		"https://api.openai.com/v1?":           false,
		"https://api.openai.com/v1#x":          false,
		"https://api.openai.com/v1#":           false,
		"https:api.openai.com":                 false,
		"https:///v1":                          false,
		"https://:443/v1":                      false,
		"//api.openai.com/v1":                  false,
		"api.openai.com/v1":                    false,
		"HTTPS://api.openai.com/v1":            false,
		"https://api.openai.com/v 1":           false,
		"https://api.openai.com/v1\n":          false,
		" https://api.openai.com/v1":           false,
		"https://api.openai.com/%zz":           false,
		"https://api.open%61i.com/v1":          false,
	} {
		if got := ValidBaseURL(s); got != want {
			t.Errorf("ValidBaseURL(%q) = %v, want %v", s, got, want)
		}
	}
}

func TestValidModelFor(t *testing.T) {
	t.Parallel()

	tests := []struct {
		model             string
		anthropic, openai bool
	}{
		{"claude-opus-5-5", true, true},
		{"claude-opus-5-5-20261101", true, true},
		{"claude-A", false, true},
		{"gpt-5-mini", false, true},
		{"gemini-2.5-pro", false, true},
		{"llama3.1:8b", false, true},
		{"qwen2.5-coder:32b-instruct-q4_K_M", false, true},
		{"meta-llama/Llama-3.1-8B-Instruct", false, true},
		{"a", false, true},
		{strings.Repeat("a", 128), false, true},
		{strings.Repeat("a", 129), false, false},
		{"", false, false},
		{"-model", false, false},
		{"/model", false, false},
		{"llama 3", false, false},
		{"llama3\n", false, false},
		{"model@latest", false, false},
		{"model?x", false, false},
		{"modél", false, false},
	}

	for _, tc := range tests {
		got := [3]bool{ValidModelFor("", tc.model), ValidModelFor(ProviderOpenAI, tc.model), ValidModelFor("gemini", tc.model)}
		if want := [3]bool{tc.anthropic, tc.openai, false}; got != want {
			t.Errorf("%q: anthropic, openai, unknown = %v, want %v", tc.model, got, want)
		}

		if ValidModel(tc.model) != tc.openai {
			t.Errorf("ValidModel(%q) = %v, want %v", tc.model, !tc.openai, tc.openai)
		}
	}
}
