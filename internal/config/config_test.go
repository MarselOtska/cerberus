package config

import (
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"

	"github.com/MarselOtska/cerberus/internal/pack"
	"github.com/MarselOtska/cerberus/internal/review"
	"github.com/MarselOtska/cerberus/internal/suppress"
)

// planted looks like a credential. No error may quote it (T10), wherever the
// file puts it.
const planted = "ghp_CerberusPlantedSecret0123456789abcd"

func TestParse(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		in      string
		want    Config
		wantErr error
	}{
		{name: "version only", in: "version: 1\n", want: Config{FailOn: review.SeverityHigh, Model: DefaultModel, Provider: ProviderAnthropic}, wantErr: nil},
		{name: "fail_on high", in: "version: 1\nfail_on: high\n", want: Config{FailOn: review.SeverityHigh, Model: DefaultModel, Provider: ProviderAnthropic}, wantErr: nil},
		{name: "fail_on medium", in: "version: 1\nfail_on: medium\n", want: Config{FailOn: review.SeverityMedium, Model: DefaultModel, Provider: ProviderAnthropic}, wantErr: nil},
		{name: "fail_on low", in: "version: 1\nfail_on: low\n", want: Config{FailOn: review.SeverityLow, Model: DefaultModel, Provider: ProviderAnthropic}, wantErr: nil},
		{name: "fail_on none", in: "fail_on: none\nversion: 1\n", want: Config{FailOn: 0, Model: DefaultModel, Provider: ProviderAnthropic}, wantErr: nil},
		{name: "quoted fail_on", in: "version: 1\nfail_on: \"low\"\n", want: Config{FailOn: review.SeverityLow, Model: DefaultModel, Provider: ProviderAnthropic}, wantErr: nil},
		{name: "comments", in: "# settings\nversion: 1 # v1\n# end\n", want: Config{FailOn: review.SeverityHigh, Model: DefaultModel, Provider: ProviderAnthropic}, wantErr: nil},
		{name: "flow mapping", in: "{version: 1, fail_on: none}\n", want: Config{FailOn: 0, Model: DefaultModel, Provider: ProviderAnthropic}, wantErr: nil},
		{name: "document marker", in: "---\nversion: 1\n", want: Config{FailOn: review.SeverityHigh, Model: DefaultModel, Provider: ProviderAnthropic}, wantErr: nil},
		{name: "no trailing newline", in: "version: 1", want: Config{FailOn: review.SeverityHigh, Model: DefaultModel, Provider: ProviderAnthropic}, wantErr: nil},

		{
			name: "suppressions",
			in: "version: 1\nsuppressions:\n  - rule: AGT-006\n    path: docs/examples/\n    reason: \"  Examples, kept on purpose.  \"\n" +
				"  - {rule: gitleaks/not-scanned, path: fixtures/key.pem, reason: a fixture}\n",
			want: Config{FailOn: review.SeverityHigh, Model: DefaultModel, Provider: ProviderAnthropic, Suppressions: []suppress.Entry{
				{Rule: "AGT-006", Path: "docs/examples/", Reason: "Examples, kept on purpose."},
				{Rule: "gitleaks/not-scanned", Path: "fixtures/key.pem", Reason: "a fixture"},
			}},
			wantErr: nil,
		},
		{name: "no suppressions", in: "version: 1\nsuppressions: []\n", want: Config{FailOn: review.SeverityHigh, Model: DefaultModel, Provider: ProviderAnthropic, Suppressions: []suppress.Entry{}}, wantErr: nil},
		{name: "at the entry cap", in: "version: 1\nsuppressions:\n" + entries(suppress.MaxEntries), want: Config{FailOn: review.SeverityHigh, Model: DefaultModel, Provider: ProviderAnthropic, Suppressions: repeated(suppress.MaxEntries)}, wantErr: nil},
		{name: "over the entry cap", in: "version: 1\nsuppressions:\n" + entries(suppress.MaxEntries+1), want: Default(), wantErr: ErrSuppressions},
		{name: "suppressions null", in: "version: 1\nsuppressions:\n", want: Default(), wantErr: ErrSuppressions},
		{name: "suppressions mapping", in: "version: 1\nsuppressions:\n  rule: AGT-001\n", want: Default(), wantErr: ErrSuppressions},
		{name: "suppressions scalar", in: "version: 1\nsuppressions: AGT-001\n", want: Default(), wantErr: ErrSuppressions},
		{name: "duplicate suppressions", in: "version: 1\nsuppressions: []\nsuppressions: []\n", want: Default(), wantErr: ErrDuplicateKey},
		{name: "entry scalar", in: "version: 1\nsuppressions:\n  - AGT-001\n", want: Default(), wantErr: ErrSuppression},
		{name: "entry missing reason", in: "version: 1\nsuppressions:\n  - {rule: AGT-001, path: a}\n", want: Default(), wantErr: ErrSuppression},
		{name: "entry missing rule", in: "version: 1\nsuppressions:\n  - {path: a, reason: r}\n", want: Default(), wantErr: ErrSuppression},
		{name: "entry unknown key", in: "version: 1\nsuppressions:\n  - {rule: AGT-001, path: a, reason: r, until: 2027}\n", want: Default(), wantErr: ErrUnknownKey},
		{name: "entry duplicate key", in: "version: 1\nsuppressions:\n  - {rule: AGT-001, path: a, path: b, reason: r}\n", want: Default(), wantErr: ErrDuplicateKey},
		{name: "entry number value", in: "version: 1\nsuppressions:\n  - {rule: AGT-001, path: 7, reason: r}\n", want: Default(), wantErr: ErrSuppression},
		{name: "entry block reason", in: "version: 1\nsuppressions:\n  - rule: AGT-001\n    path: a\n    reason: |\n      two\n      lines\n", want: Default(), wantErr: ErrSuppression},
		{name: "entry model rule", in: "version: 1\nsuppressions:\n  - {rule: model/secret, path: a, reason: r}\n", want: Default(), wantErr: suppress.ErrRule},
		{name: "entry wildcard rule", in: "version: 1\nsuppressions:\n  - {rule: \"AGT-*\", path: a, reason: r}\n", want: Default(), wantErr: suppress.ErrRule},
		{name: "entry whole repo", in: "version: 1\nsuppressions:\n  - {rule: AGT-001, path: /, reason: r}\n", want: Default(), wantErr: suppress.ErrPath},
		{name: "entry dot dot", in: "version: 1\nsuppressions:\n  - {rule: AGT-001, path: docs/../x, reason: r}\n", want: Default(), wantErr: suppress.ErrPath},
		{name: "entry glob", in: "version: 1\nsuppressions:\n  - {rule: AGT-001, path: \"docs/*\", reason: r}\n", want: Default(), wantErr: suppress.ErrPath},
		{name: "entry empty reason", in: "version: 1\nsuppressions:\n  - {rule: AGT-001, path: a, reason: \"  \"}\n", want: Default(), wantErr: suppress.ErrReason},
		{name: "entry newline reason", in: "version: 1\nsuppressions:\n  - {rule: AGT-001, path: a, reason: \"a\\nb\"}\n", want: Default(), wantErr: suppress.ErrReason},

		{name: "empty", in: "", want: Default(), wantErr: ErrMissingVersion},
		{name: "only comments", in: "# nothing\n# here\n", want: Default(), wantErr: ErrMissingVersion},
		{name: "only marker", in: "---\n", want: Default(), wantErr: ErrMissingVersion},
		{name: "missing version", in: "fail_on: none\n", want: Default(), wantErr: ErrMissingVersion},
		{name: "version 2", in: "version: 2\n", want: Default(), wantErr: ErrVersion},
		{name: "version 0", in: "version: 0\n", want: Default(), wantErr: ErrVersion},
		{name: "version string", in: "version: \"1\"\n", want: Default(), wantErr: ErrVersion},
		{name: "version float", in: "version: 1.0\n", want: Default(), wantErr: ErrVersion},
		{name: "version hex", in: "version: 0x1\n", want: Default(), wantErr: ErrVersion},
		{name: "version null", in: "version:\n", want: Default(), wantErr: ErrVersion},
		{name: "version list", in: "version: [1]\n", want: Default(), wantErr: ErrVersion},
		{name: "bad fail_on", in: "version: 1\nfail_on: critical\n", want: Default(), wantErr: ErrFailOn},
		{name: "fail_on case", in: "version: 1\nfail_on: HIGH\n", want: Default(), wantErr: ErrFailOn},
		{name: "fail_on bool", in: "version: 1\nfail_on: false\n", want: Default(), wantErr: ErrFailOn},
		{name: "fail_on number", in: "version: 1\nfail_on: 3\n", want: Default(), wantErr: ErrFailOn},
		{name: "fail_on mapping", in: "version: 1\nfail_on:\n  level: high\n", want: Default(), wantErr: ErrFailOn},
		{name: "unknown key", in: "version: 1\nfail_open: true\n", want: Default(), wantErr: ErrUnknownKey},
		{name: "key case", in: "Version: 1\n", want: Default(), wantErr: ErrUnknownKey},
		{name: "integer key", in: "version: 1\n1: high\n", want: Default(), wantErr: ErrUnknownKey},
		{name: "merge key", in: "version: 1\n<<: {fail_on: none}\n", want: Default(), wantErr: ErrUnknownKey},
		{name: "complex key", in: "? version\n: 1\n", want: Default(), wantErr: ErrUnknownKey},
		{name: "duplicate key", in: "version: 1\nfail_on: high\nfail_on: none\n", want: Default(), wantErr: ErrDuplicateKey},
		{name: "duplicate version", in: "version: 1\nversion: 1\n", want: Default(), wantErr: ErrDuplicateKey},
		{name: "anchor", in: "version: &v 1\n", want: Default(), wantErr: ErrAnchor},
		{name: "alias", in: "version: 1\nfail_on: &f high\nx: *f\n", want: Default(), wantErr: ErrAnchor},
		{name: "anchored mapping", in: "&top\nversion: 1\n", want: Default(), wantErr: ErrAnchor},
		{
			name:    "billion laughs",
			in:      "version: 1\na: &a [x, x, x, x, x, x, x, x, x]\nb: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a]\nc: [*b, *b, *b, *b, *b, *b, *b, *b, *b]\n",
			want:    Default(),
			wantErr: ErrAnchor,
		},
		{name: "tag", in: "version: !!int 1\n", want: Default(), wantErr: ErrTag},
		{name: "local tag", in: "version: 1\nfail_on: !x high\n", want: Default(), wantErr: ErrTag},
		{name: "directive", in: "%YAML 1.2\n---\nversion: 1\n", want: Default(), wantErr: ErrTag},
		{name: "two documents", in: "version: 1\n---\nfail_on: none\n", want: Default(), wantErr: ErrDocuments},
		{name: "second empty document", in: "version: 1\n---\n", want: Default(), wantErr: ErrDocuments},
		// An empty first document must not hide the second one's fail_on, nor
		// let it through: whatever the parser makes of it, Parse fails closed.
		{name: "empty first document", in: "---\n---\nversion: 1\nfail_on: low\n", want: Default(), wantErr: ErrMissingVersion},
		{name: "list", in: "- version: 1\n", want: Default(), wantErr: ErrNotMapping},
		{name: "scalar", in: "version\n", want: Default(), wantErr: ErrNotMapping},
		{name: "number", in: "1\n", want: Default(), wantErr: ErrNotMapping},
		{name: "syntax", in: "version: 1\nfail_on: [high\n", want: Default(), wantErr: ErrSyntax},
		{name: "tab indent", in: "version: 1\n\tfail_on: high\n", want: Default(), wantErr: ErrSyntax},
		{name: "deep flow nesting", in: "version: 1\nreason: " + strings.Repeat("[", 100) + strings.Repeat("]", 100) + "\n", want: Default(), wantErr: ErrTooDeep},
		{name: "too many tokens", in: "version: 1\nreason: [" + strings.Repeat("1, ", 6000) + "1]\n", want: Default(), wantErr: ErrTooManyTokens},
		{name: "deep block nesting", in: "version: 1\nreason:\n" + nestedKeys(100), want: Default(), wantErr: ErrTooDeep},
		{name: "reason model", in: "version: 1\nreason:\n  model: claude-sonnet-5-5\n", want: Config{FailOn: review.SeverityHigh, Model: "claude-sonnet-5-5", Provider: ProviderAnthropic}, wantErr: nil},
		{name: "reason flow", in: "version: 1\nreason: {model: claude-opus-5-5-20261101}\n", want: Config{FailOn: review.SeverityHigh, Model: "claude-opus-5-5-20261101", Provider: ProviderAnthropic}, wantErr: nil},
		{name: "reason empty mapping", in: "version: 1\nreason: {}\n", want: Config{FailOn: review.SeverityHigh, Model: DefaultModel, Provider: ProviderAnthropic}, wantErr: nil},
		{name: "reason null", in: "version: 1\nreason:\n", want: Default(), wantErr: ErrNotMapping},
		{name: "reason scalar", in: "version: 1\nreason: claude-opus-5-5\n", want: Default(), wantErr: ErrNotMapping},
		{name: "reason unknown key", in: "version: 1\nreason:\n  temperature: 0\n", want: Default(), wantErr: ErrUnknownKey},
		{name: "reason duplicate model", in: "version: 1\nreason:\n  model: claude-a\n  model: claude-b\n", want: Default(), wantErr: ErrDuplicateKey},
		{name: "duplicate reason", in: "version: 1\nreason: {model: claude-a}\nreason: {model: claude-b}\n", want: Default(), wantErr: ErrDuplicateKey},
		{name: "model not claude", in: "version: 1\nreason:\n  model: gpt-5\n", want: Default(), wantErr: ErrModel},
		{name: "model upper case", in: "version: 1\nreason:\n  model: claude-Opus\n", want: Default(), wantErr: ErrModel},
		{name: "model with space", in: "version: 1\nreason:\n  model: \"claude-opus 5\"\n", want: Default(), wantErr: ErrModel},
		{name: "model number", in: "version: 1\nreason:\n  model: 5\n", want: Default(), wantErr: ErrModel},
		{name: "model too long", in: "version: 1\nreason:\n  model: claude-" + strings.Repeat("a", 61) + "\n", want: Default(), wantErr: ErrModel},
		{name: "oversize", in: "version: 1\n" + strings.Repeat("#", MaxBytes), want: Default(), wantErr: ErrTooLarge},
		{
			name: "local ollama", in: "version: 1\nreason:\n  provider: openai\n  base_url: http://localhost:11434/v1\n  model: llama3.1:8b\n",
			want: Config{FailOn: review.SeverityHigh, Model: "llama3.1:8b", Provider: ProviderOpenAI, BaseURL: "http://localhost:11434/v1"}, wantErr: nil,
		},
		{
			name: "openai keys in any order", in: "version: 1\nreason: {model: gpt-5-mini, base_url: \"https://api.openai.com/v1\", provider: openai}\n",
			want: Config{FailOn: review.SeverityHigh, Model: "gpt-5-mini", Provider: ProviderOpenAI, BaseURL: "https://api.openai.com/v1"}, wantErr: nil,
		},
		{
			name: "vllm model with a slash", in: "version: 1\nreason:\n  provider: openai\n  base_url: https://vllm.example:8443/v1\n  model: meta-llama/Llama-3.1-8B-Instruct\n",
			want: Config{FailOn: review.SeverityHigh, Model: "meta-llama/Llama-3.1-8B-Instruct", Provider: ProviderOpenAI, BaseURL: "https://vllm.example:8443/v1"}, wantErr: nil,
		},
		{name: "anthropic named", in: "version: 1\nreason:\n  provider: anthropic\n", want: Config{FailOn: review.SeverityHigh, Model: DefaultModel, Provider: ProviderAnthropic}, wantErr: nil},
		{name: "unknown provider", in: "version: 1\nreason:\n  provider: gemini\n", want: Default(), wantErr: ErrProvider},
		{name: "provider upper case", in: "version: 1\nreason:\n  provider: OpenAI\n", want: Default(), wantErr: ErrProvider},
		{name: "provider number", in: "version: 1\nreason:\n  provider: 1\n", want: Default(), wantErr: ErrProvider},
		{name: "duplicate provider", in: "version: 1\nreason:\n  provider: openai\n  provider: anthropic\n", want: Default(), wantErr: ErrDuplicateKey},
		{name: "duplicate base_url", in: "version: 1\nreason:\n  base_url: https://a.example\n  base_url: https://b.example\n", want: Default(), wantErr: ErrDuplicateKey},
		{name: "openai without base_url", in: "version: 1\nreason:\n  provider: openai\n  model: gpt-5\n", want: Default(), wantErr: ErrEndpoint},
		{name: "openai without model", in: "version: 1\nreason:\n  provider: openai\n  base_url: http://localhost:11434/v1\n", want: Default(), wantErr: ErrEndpoint},
		{name: "base_url without provider", in: "version: 1\nreason:\n  base_url: https://api.openai.com/v1\n", want: Default(), wantErr: ErrEndpoint},
		{name: "base_url with anthropic", in: "version: 1\nreason:\n  provider: anthropic\n  base_url: https://api.anthropic.com\n", want: Default(), wantErr: ErrEndpoint},
		{name: "plain http off the machine", in: "version: 1\nreason:\n  provider: openai\n  base_url: http://ollama.lan:11434/v1\n  model: m\n", want: Default(), wantErr: ErrBaseURL},
		{name: "base_url with user", in: "version: 1\nreason:\n  provider: openai\n  base_url: https://u:p@api.openai.com/v1\n  model: m\n", want: Default(), wantErr: ErrBaseURL},
		{name: "base_url with query", in: "version: 1\nreason:\n  provider: openai\n  base_url: https://api.openai.com/v1?k=v\n  model: m\n", want: Default(), wantErr: ErrBaseURL},
		{name: "base_url number", in: "version: 1\nreason:\n  provider: openai\n  base_url: 1\n  model: m\n", want: Default(), wantErr: ErrBaseURL},
		{name: "base_url too long", in: "version: 1\nreason:\n  provider: openai\n  base_url: https://" + strings.Repeat("a", MaxBaseURL) + "\n  model: m\n", want: Default(), wantErr: ErrBaseURL},
		{name: "openai model with space", in: "version: 1\nreason:\n  provider: openai\n  base_url: http://localhost:11434/v1\n  model: \"llama 3\"\n", want: Default(), wantErr: ErrModel},
		{name: "openai model too long", in: "version: 1\nreason:\n  provider: openai\n  base_url: http://localhost:11434/v1\n  model: " + strings.Repeat("a", 129) + "\n", want: Default(), wantErr: ErrModel},
		{name: "anthropic keeps the claude check", in: "version: 1\nreason:\n  provider: anthropic\n  model: llama3.1:8b\n", want: Default(), wantErr: ErrModel},

		{
			name: "allow_remote_mcp",
			in:   "version: 1\nrules:\n  AGT-005:\n    allow_remote_mcp:\n      - api.githubcopilot.com\n      - mcp.example.org\n      - \"10.0.0.7\"\n",
			want: Config{FailOn: review.SeverityHigh, Model: DefaultModel, Provider: ProviderAnthropic, AllowRemoteMCP: []string{"api.githubcopilot.com", "mcp.example.org", "10.0.0.7"}},
		},
		{name: "allow_remote_mcp empty", in: "version: 1\nrules: {AGT-005: {allow_remote_mcp: []}}\n", want: Config{FailOn: review.SeverityHigh, Model: DefaultModel, Provider: ProviderAnthropic, AllowRemoteMCP: []string{}}},
		{name: "rules empty", in: "version: 1\nrules: {}\n", want: Default()},
		{name: "allow_remote_mcp at the cap", in: "version: 1\nrules: {AGT-005: {allow_remote_mcp: [" + hosts(MaxHosts) + "]}}\n", want: Config{FailOn: review.SeverityHigh, Model: DefaultModel, Provider: ProviderAnthropic, AllowRemoteMCP: hostList(MaxHosts)}},
		{name: "allow_remote_mcp over the cap", in: "version: 1\nrules: {AGT-005: {allow_remote_mcp: [" + hosts(MaxHosts+1) + "]}}\n", want: Default(), wantErr: ErrAllowRemoteMCP},
		{name: "rules scalar", in: "version: 1\nrules: AGT-005\n", want: Default(), wantErr: ErrNotMapping},
		{name: "rule not configurable", in: "version: 1\nrules: {AGT-001: {}}\n", want: Default(), wantErr: ErrUnknownKey},
		{name: "rule scalar", in: "version: 1\nrules: {AGT-005: x}\n", want: Default(), wantErr: ErrNotMapping},
		{name: "rule unknown key", in: "version: 1\nrules: {AGT-005: {allow_remote: [a.example]}}\n", want: Default(), wantErr: ErrUnknownKey},
		{name: "rule duplicate", in: "version: 1\nrules:\n  AGT-005: {}\n  AGT-005: {}\n", want: Default(), wantErr: ErrDuplicateKey},
		{name: "allow_remote_mcp duplicate key", in: "version: 1\nrules: {AGT-005: {allow_remote_mcp: [], allow_remote_mcp: []}}\n", want: Default(), wantErr: ErrDuplicateKey},
		{name: "rules duplicate", in: "version: 1\nrules: {}\nrules: {}\n", want: Default(), wantErr: ErrDuplicateKey},
		{name: "allow_remote_mcp scalar", in: "version: 1\nrules: {AGT-005: {allow_remote_mcp: a.example}}\n", want: Default(), wantErr: ErrAllowRemoteMCP},
		{name: "allow_remote_mcp null", in: "version: 1\nrules:\n  AGT-005:\n    allow_remote_mcp:\n", want: Default(), wantErr: ErrAllowRemoteMCP},
		{name: "host uppercase", in: "version: 1\nrules: {AGT-005: {allow_remote_mcp: [MCP.example.org]}}\n", want: Default(), wantErr: ErrHost},
		{name: "host wildcard", in: "version: 1\nrules: {AGT-005: {allow_remote_mcp: [\"*.example.org\"]}}\n", want: Default(), wantErr: ErrHost},
		{name: "host with port", in: "version: 1\nrules: {AGT-005: {allow_remote_mcp: [\"mcp.example.org:443\"]}}\n", want: Default(), wantErr: ErrHost},
		{name: "host with scheme", in: "version: 1\nrules: {AGT-005: {allow_remote_mcp: [\"https://mcp.example.org\"]}}\n", want: Default(), wantErr: ErrHost},
		{name: "host trailing dot", in: "version: 1\nrules: {AGT-005: {allow_remote_mcp: [mcp.example.org.]}}\n", want: Default(), wantErr: ErrHost},
		{name: "host leading hyphen", in: "version: 1\nrules: {AGT-005: {allow_remote_mcp: [-mcp.example.org]}}\n", want: Default(), wantErr: ErrHost},
		{name: "host empty label", in: "version: 1\nrules: {AGT-005: {allow_remote_mcp: [mcp..example.org]}}\n", want: Default(), wantErr: ErrHost},
		{name: "host label too long", in: "version: 1\nrules: {AGT-005: {allow_remote_mcp: [" + strings.Repeat("a", 64) + ".example]}}\n", want: Default(), wantErr: ErrHost},
		{name: "host number", in: "version: 1\nrules: {AGT-005: {allow_remote_mcp: [1]}}\n", want: Default(), wantErr: ErrHost},
		{name: "host listed twice", in: "version: 1\nrules: {AGT-005: {allow_remote_mcp: [a.example, a.example]}}\n", want: Default(), wantErr: ErrHost},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := Parse(review.NewUntrusted(tc.in))
			if diff := cmp.Diff(tc.wantErr, err, cmpopts.EquateErrors()); diff != "" {
				t.Fatalf("Parse() error mismatch (-want +got):\n%s\nerror: %v", diff, err)
			}

			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("Parse() mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestParseAtCap(t *testing.T) {
	t.Parallel()

	in := "version: 1\n"
	in += strings.Repeat("#", MaxBytes-len(in))

	if _, err := Parse(review.NewUntrusted(in)); err != nil {
		t.Fatalf("Parse() of exactly MaxBytes = %v, want nil", err)
	}
}

// TestParseErrorsDoNotQuote plants a credential in every place an error can
// arise and checks that no message holds it, nor any piece of it.
func TestParseErrorsDoNotQuote(t *testing.T) {
	t.Parallel()

	inputs := map[string]string{
		"unknown key":         "version: 1\n" + planted + ": high\n",
		"bad fail_on":         "version: 1\nfail_on: " + planted + "\n",
		"bad version":         "version: " + planted + "\n",
		"anchor name":         "version: 1\nfail_on: &" + planted + " high\n",
		"alias name":          "version: 1\nfail_on: *" + planted + "\n",
		"tag":                 "version: !" + planted + " 1\n",
		"syntax":              "version: 1\nfail_on: [" + planted + "\n",
		"syntax quote":        "version: 1\nfail_on: \"" + planted + "\n",
		"scalar":              planted + "\n",
		"two documents":       "version: 1\n---\n" + planted + "\n",
		"duplicate":           "version: 1\nfail_on: high\nfail_on: " + planted + "\n",
		"list":                "- " + planted + "\n",
		"bad indent":          "version: 1\n  " + planted + ": x\n",
		"oversize":            "version: 1\n# " + strings.Repeat(planted, MaxBytes/len(planted)+1) + "\n",
		"reason key":          "version: 1\nreason:\n  " + planted + ": x\n",
		"reason model":        "version: 1\nreason:\n  model: " + planted + "\n",
		"reason scalar":       "version: 1\nreason: " + planted + "\n",
		"reason provider":     "version: 1\nreason:\n  provider: " + planted + "\n",
		"reason base_url":     "version: 1\nreason:\n  provider: openai\n  model: m\n  base_url: https://x.example/" + planted + "?q\n",
		"reason openai model": "version: 1\nreason:\n  provider: openai\n  base_url: http://localhost/v1\n  model: \"" + planted + " x\"\n",
		"suppression rule":    "version: 1\nsuppressions:\n  - {rule: " + planted + ", path: a, reason: r}\n",
		"suppression path":    "version: 1\nsuppressions:\n  - {rule: AGT-001, path: /" + planted + ", reason: r}\n",
		"suppression reason":  "version: 1\nsuppressions:\n  - {rule: AGT-001, path: a, reason: \"" + planted + "\\nx\"}\n",
		"suppression key":     "version: 1\nsuppressions:\n  - {" + planted + ": x}\n",
		"suppression scalar":  "version: 1\nsuppressions:\n  - " + planted + "\n",
		"rules key":           "version: 1\nrules: {" + planted + ": {}}\n",
		"AGT-005 key":         "version: 1\nrules: {AGT-005: {" + planted + ": []}}\n",
		"host":                "version: 1\nrules: {AGT-005: {allow_remote_mcp: [" + planted + "]}}\n",
		"host list scalar":    "version: 1\nrules: {AGT-005: {allow_remote_mcp: " + planted + "}}\n",
	}

	for name, in := range inputs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := Parse(review.NewUntrusted(in))
			if err == nil {
				t.Fatal("Parse() = nil error, want one")
			}

			if msg := err.Error(); strings.Contains(msg, planted[:12]) || strings.Contains(msg, planted[len(planted)-12:]) {
				t.Errorf("Parse() error quotes the input: %q", msg)
			}
		})
	}
}

func TestParseErrorNamesLine(t *testing.T) {
	t.Parallel()

	_, err := Parse(review.NewUntrusted("version: 1\n\nfail_on: often\n"))

	const want = "line 3: fail_on must be high, medium, low or none"
	if err == nil || err.Error() != want {
		t.Errorf("Parse() error = %v, want %q", err, want)
	}
}

func TestParseFailOn(t *testing.T) {
	t.Parallel()

	type result struct {
		Sev review.Severity
		Err error
	}

	tests := []struct {
		in   string
		want result
	}{
		{in: "high", want: result{Sev: review.SeverityHigh, Err: nil}},
		{in: "medium", want: result{Sev: review.SeverityMedium, Err: nil}},
		{in: "low", want: result{Sev: review.SeverityLow, Err: nil}},
		{in: "none", want: result{Sev: 0, Err: nil}},
		{in: "critical", want: result{Sev: 0, Err: ErrFailOn}},
		{in: "HIGH", want: result{Sev: 0, Err: ErrFailOn}},
		{in: "", want: result{Sev: 0, Err: ErrFailOn}},
	}

	for _, tc := range tests {
		sev, err := ParseFailOn(tc.in)
		if diff := cmp.Diff(tc.want, result{Sev: sev, Err: err}, cmpopts.EquateErrors()); diff != "" {
			t.Errorf("ParseFailOn(%q) mismatch (-want +got):\n%s", tc.in, diff)
		}
	}
}

// reason.model and reason.base_url are held to the checks pack.Decode
// makes, or a config could name a model or a server that every pack then
// fails on.
func TestEndpointChecksArePacks(t *testing.T) {
	t.Parallel()

	for _, m := range []string{
		"claude-opus-5-5", "claude-a", "claude-opus-5-5-20261101", "claude-3.5", "claude-", "claude-A",
		"claude-opus 5", "gpt-5", "xclaude-a", "claude-a\n", "claude-" + strings.Repeat("a", 60), "claude-" + strings.Repeat("a", 61),
		"llama3.1:8b", "meta-llama/Llama-3.1-8B-Instruct", "qwen2.5-coder:32b-instruct-q4_K_M", "-a", "/a", "a b", "a@b",
		strings.Repeat("a", 128), strings.Repeat("a", 129), "",
	} {
		got := [2]bool{modelPattern.MatchString(m), openAIModelPattern.MatchString(m)}
		want := [2]bool{pack.ValidModelFor("", m), pack.ValidModelFor(pack.ProviderOpenAI, m)}

		if got != want {
			t.Errorf("%q: config accepts %v, pack accepts %v", m, got, want)
		}
	}

	for _, u := range []string{
		"https://api.openai.com/v1", "https://generativelanguage.googleapis.com/v1beta/openai", "http://localhost:11434/v1",
		"http://127.0.0.1:11434/v1", "http://[::1]:11434/v1", "http://localhost.:11434/v1", "http://127.0.0.2/v1",
		"http://ollama.lan/v1", "https://u:p@h.example/v1", "https://h.example/v1?x", "https://h.example/v1#x",
		"https://h.example/v1?", "HTTPS://h.example", "https:///v1", "ftp://localhost", "", "https://" + strings.Repeat("a", MaxBaseURL-8),
		"https://" + strings.Repeat("a", MaxBaseURL-7), "https://h.example/v1\n", "https://h.ex%61mple/v1",
		"http://localhost:1/v1", "http://localhost:65535/v1", "http://localhost:0/v1", "http://localhost:65536/v1",
		"https://h.example:99999/v1", "https://h.example/v1//", "https://h.example//", "https://h.example/v1/",
	} {
		if got, want := ValidBaseURL(u), pack.ValidBaseURL(u); got != want {
			t.Errorf("%q: config accepts %v, pack accepts %v", u, got, want)
		}
	}

	if MaxBaseURL != pack.MaxBaseURL || !pack.ValidModelFor("", DefaultModel) {
		t.Errorf("MaxBaseURL %d, pack.MaxBaseURL %d; DefaultModel %q must pass pack's Claude check", MaxBaseURL, pack.MaxBaseURL, DefaultModel)
	}
}

func TestIsLoopbackURL(t *testing.T) {
	t.Parallel()

	for u, want := range map[string]bool{
		"http://localhost:11434/v1": true, "http://127.0.0.1:11434/v1": true, "http://[::1]:11434/v1": true,
		"https://localhost/v1": true, "https://api.openai.com/v1": false, "http://localhost.:11434/v1": false,
		"http://127.0.0.2/v1": false, "http://localhost/v1?x": false, "": false,
		"http://localhost:0/v1": false, "http://localhost:65536/v1": false, "http://localhost:11434/v1//": false,
	} {
		if got := IsLoopbackURL(u); got != want {
			t.Errorf("IsLoopbackURL(%q) = %v, want %v", u, got, want)
		}
	}
}

// entries is n suppression entries in block style.
func entries(n int) string {
	return strings.Repeat("  - rule: AGT-006\n    path: docs/\n    reason: kept\n", n)
}

// repeated is what entries(n) parses to.
func repeated(n int) []suppress.Entry {
	out := make([]suppress.Entry, n)
	for i := range out {
		out[i] = suppress.Entry{Rule: "AGT-006", Path: "docs/", Reason: "kept"}
	}

	return out
}

// hosts is n distinct host names as a YAML flow list body.
func hosts(n int) string {
	return strings.Join(hostList(n), ", ")
}

func hostList(n int) []string {
	out := make([]string, 0, n)
	for i := range n {
		out = append(out, "h"+strconv.Itoa(i)+".example")
	}

	return out
}

func TestValidHost(t *testing.T) {
	t.Parallel()

	tests := []struct {
		in   string
		want bool
	}{
		{"api.githubcopilot.com", true},
		{"localhost", true},
		{"a-b.example", true},
		{"10.0.0.7", true},
		{strings.Repeat("a", 63) + ".example", true},
		{strings.Repeat("a.", 126) + "a", true},
		{strings.Repeat("a.", 126) + "ab", false}, // 254 characters
		{"", false},
		{"A.example", false},
		{"*.example", false},
		{"a.example:443", false},
		{"https://a.example", false},
		{"a.example.", false},
		{".a.example", false},
		{"a-.example", false},
		{"a_b.example", false},
		{"[::1]", false},
		{"a .example", false},
		{"\u00e9.example", false},
	}

	for _, tc := range tests {
		if got := ValidHost(tc.in); got != tc.want {
			t.Errorf("ValidHost(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

// nestedKeys is a block mapping nested depth levels deep, from indent 2.
func nestedKeys(depth int) string {
	var b strings.Builder
	for i := range depth {
		b.WriteString(strings.Repeat(" ", 2+i) + "a:\n")
	}

	return b.String()
}
