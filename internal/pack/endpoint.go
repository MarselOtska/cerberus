package pack

import (
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// ProviderOpenAI names the OpenAI-compatible Chat Completions API (ADR 0010).
// A pack without a provider is for Anthropic, so an Anthropic pack is the
// same bytes it was before the field existed.
const ProviderOpenAI = "openai"

// MaxBaseURL bounds base_url. An API root is a scheme, a host, a port and a
// short path such as /v1 or /v1beta/openai.
const MaxBaseURL = 256

// claudePattern is what an Anthropic model name may be: it is sent to the
// API and written to model.json, so it is held to a small alphabet.
var claudePattern = regexp.MustCompile(`^claude-[a-z0-9.-]{1,60}$`)

// openAIPattern is what a model name for an OpenAI-compatible server may be:
// gpt-5-mini, gemini-2.5-pro, llama3.1:8b, qwen2.5-coder:32b-instruct-q4_K_M
// or meta-llama/Llama-3.1-8B-Instruct. Every Claude name matches it too.
var openAIPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$`)

// ValidModel reports whether s is a model name Cerberus sends to any
// provider. model.json does not name its provider, so Verify checks this.
func ValidModel(s string) bool {
	return openAIPattern.MatchString(s)
}

// ValidModelFor reports whether s is a model name Cerberus sends to
// provider: a Claude name for Anthropic (provider ""), the wider alphabet
// for ProviderOpenAI, and nothing for any other provider.
func ValidModelFor(provider, s string) bool {
	switch provider {
	case "":
		return claudePattern.MatchString(s)
	case ProviderOpenAI:
		return openAIPattern.MatchString(s)
	default:
		return false
	}
}

// ValidBaseURL reports whether s is a base URL the OpenAI-compatible client
// may send the model key and the pack to: https to any host, or http only to
// a loopback literal (localhost, 127.0.0.1 or ::1) for a local server such as
// Ollama; a host, no user or password, no query, no fragment, at most
// MaxBaseURL bytes, a port in 1..65535 if any, a path that does not end
// in "//", and in the form url.Parse writes back, so no odd escape
// or case can make two readers see two hosts. internal/config holds the same
// rule; a test keeps the two equal.
func ValidBaseURL(s string) bool {
	if s == "" || len(s) > MaxBaseURL {
		return false
	}

	u, err := url.Parse(s)
	if err != nil || u.String() != s || u.Opaque != "" || u.User != nil || u.Host == "" || u.Hostname() == "" ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" ||
		strings.HasSuffix(u.Path, "//") || !validPort(u.Port()) {
		return false
	}

	switch u.Scheme {
	case "https":
		return true
	case "http":
		return IsLoopbackHost(u.Hostname())
	default:
		return false
	}
}

// IsLoopbackHost reports whether host is one of the loopback literals: the
// names, not any address that resolves to loopback, so no DNS answer decides.
func IsLoopbackHost(host string) bool {
	switch host {
	case "localhost", "127.0.0.1", "::1":
		return true
	default:
		return false
	}
}

// ValidEndpoint reports whether a pack's provider, base URL and model fit
// together: Anthropic with no base URL and a Claude name, or ProviderOpenAI
// with a valid base URL and a name of the wider alphabet.
func ValidEndpoint(provider, baseURL, model string) bool {
	switch provider {
	case "":
		return baseURL == "" && ValidModelFor(provider, model)
	case ProviderOpenAI:
		return ValidBaseURL(baseURL) && ValidModelFor(provider, model)
	default:
		return false
	}
}

// validPort reports whether port, from url.URL.Port, is empty or a TCP port:
// url.Parse checks only that it is digits.
func validPort(port string) bool {
	if port == "" {
		return true
	}

	n, err := strconv.Atoi(port)

	return err == nil && n >= 1 && n <= 65535
}
