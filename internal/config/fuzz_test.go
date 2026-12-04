package config

import (
	"errors"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/MarselOtska/cerberus/internal/review"
	"github.com/MarselOtska/cerberus/internal/suppress"
)

// FuzzParse checks that no input panics, that every error is one of the
// sentinels, and that what parses holds a valid threshold and model and
// survives a round trip.
func FuzzParse(f *testing.F) {
	for _, seed := range []string{
		"version: 1\n", "version: 1\nfail_on: none\n", "{version: 1, fail_on: low}", "",
		"# c\n", "version: &a 1\nx: *a\n", "version: !!int 1\n", "a: 1\n---\nb: 2\n",
		"version: 1\nversion: 1\n", "- 1\n", "version: [\n", "? version\n: 1\n",
		"version: 1\n<<: {fail_on: none}\n", "%YAML 1.2\n---\nversion: 1\n",
		"version: 1\nreason:\n  model: claude-a\n", "version: 1\nreason: {model: x}\n",
		"version: 1\nsuppressions:\n  - rule: AGT-006\n    path: docs/\n    reason: kept\n",
		"version: 1\nsuppressions: [{rule: AGT-001, path: a, reason: r}]\n", "version: 1\nsuppressions: []\n",
		"version: 1\nreason:\n  provider: openai\n  base_url: http://localhost:11434/v1\n  model: llama3.1:8b\n",
		"version: 1\nreason: {provider: openai, base_url: \"https://api.openai.com/v1\", model: gpt-5}\n",
		"version: 1\nreason: {provider: anthropic, model: claude-a}\n", "version: 1\nreason: {base_url: \"http://[::1]/\"}\n",
		"version: 1\nrules:\n  AGT-005:\n    allow_remote_mcp:\n      - api.githubcopilot.com\n",
		"version: 1\nrules: {AGT-005: {allow_remote_mcp: [a.example, b-1.example, 10.0.0.7]}}\n",
		"version: 1\nrules: {AGT-005: {allow_remote_mcp: []}}\n", "version: 1\nrules: {}\n",
		"version: 1\nrules: {AGT-005: {allow_remote_mcp: [\"*.a.example\", A.example, \"a.example:1\"]}}\n",
	} {
		f.Add([]byte(seed))
	}

	// names holds every threshold fail_on can set, with its spelling.
	names := map[review.Severity]string{
		0: "none", review.SeverityLow: "low", review.SeverityMedium: "medium", review.SeverityHigh: "high",
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		cfg, err := Parse(review.NewUntrusted(string(data)))
		if err != nil {
			if !cmp.Equal(cfg, Default()) {
				t.Fatalf("Parse() = %+v with an error, want Default()", cfg)
			}

			if !isSentinel(err) {
				t.Fatalf("Parse() error %v wraps no sentinel", err)
			}

			return
		}

		name, ok := names[cfg.FailOn]
		if !ok || !validReason(cfg) || suppress.Validate(cfg.Suppressions) != nil || !validHosts(cfg.AllowRemoteMCP) {
			t.Fatalf("Parse() = %+v, not a threshold, a model and suppressions the file can set", cfg)
		}

		again, err := Parse(review.NewUntrusted(render(name, cfg)))
		if err != nil || !cmp.Equal(again, cfg, cmp.Comparer(sameEntries)) {
			t.Fatalf("round trip: Parse(render of %+v) = %+v, %v", cfg, again, err)
		}
	})
}

// render writes cfg back as a .cerberus.yaml, suppressions as quoted strings.
func render(failOn string, cfg Config) string {
	var b strings.Builder

	b.WriteString("version: 1\nfail_on: " + failOn + "\nreason:\n  model: " + strconv.Quote(cfg.Model) + "\n  provider: " + cfg.Provider + "\n")

	if cfg.BaseURL != "" {
		b.WriteString("  base_url: " + strconv.Quote(cfg.BaseURL) + "\n")
	}

	switch {
	case cfg.Suppressions == nil:
	case len(cfg.Suppressions) == 0:
		b.WriteString("suppressions: []\n")
	default:
		b.WriteString("suppressions:\n")
	}

	for _, e := range cfg.Suppressions {
		b.WriteString("  - rule: " + strconv.Quote(e.Rule) + "\n    path: " + strconv.Quote(e.Path) +
			"\n    reason: " + strconv.Quote(e.Reason) + "\n")
	}

	if cfg.AllowRemoteMCP != nil {
		b.WriteString("rules:\n  AGT-005:\n    allow_remote_mcp: [")

		for i, h := range cfg.AllowRemoteMCP {
			if i > 0 {
				b.WriteString(", ")
			}

			b.WriteString(strconv.Quote(h))
		}

		b.WriteString("]\n")
	}

	return b.String()
}

// validHosts reports whether hosts is a list allow_remote_mcp can set: at
// most MaxHosts distinct names that ValidHost accepts.
func validHosts(hosts []string) bool {
	seen := map[string]bool{}

	for _, h := range hosts {
		if !ValidHost(h) || seen[h] {
			return false
		}

		seen[h] = true
	}

	return len(hosts) <= MaxHosts
}

// validReason reports whether cfg's reason settings are ones the file can
// set: a Claude model and no base URL for anthropic, or a model of the wider
// alphabet and a valid base URL for openai.
func validReason(cfg Config) bool {
	switch cfg.Provider {
	case ProviderAnthropic:
		return cfg.BaseURL == "" && modelPattern.MatchString(cfg.Model)
	case ProviderOpenAI:
		return ValidBaseURL(cfg.BaseURL) && openAIModelPattern.MatchString(cfg.Model)
	default:
		return false
	}
}

// sameEntries treats a nil and an empty list alike.
func sameEntries(a, b []suppress.Entry) bool {
	if len(a) != len(b) {
		return false
	}

	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}

	return true
}

// isSentinel reports whether err wraps one of the errors Parse documents.
func isSentinel(err error) bool {
	for _, s := range []error{
		ErrTooLarge, ErrSyntax, ErrTooDeep, ErrTooManyTokens, ErrDocuments, ErrAnchor, ErrTag, ErrNotMapping,
		ErrUnknownKey, ErrDuplicateKey, ErrMissingVersion, ErrVersion, ErrFailOn, ErrModel, ErrProvider, ErrBaseURL, ErrEndpoint,
		ErrSuppressions, ErrSuppression, ErrAllowRemoteMCP, ErrHost, suppress.ErrRule, suppress.ErrPath, suppress.ErrReason,
	} {
		if errors.Is(err, s) {
			return true
		}
	}

	return false
}
