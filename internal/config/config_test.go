package config

import (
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
		{name: "version only", in: "version: 1\n", want: Config{FailOn: review.SeverityHigh, Model: DefaultModel}, wantErr: nil},
		{name: "fail_on high", in: "version: 1\nfail_on: high\n", want: Config{FailOn: review.SeverityHigh, Model: DefaultModel}, wantErr: nil},
		{name: "fail_on medium", in: "version: 1\nfail_on: medium\n", want: Config{FailOn: review.SeverityMedium, Model: DefaultModel}, wantErr: nil},
		{name: "fail_on low", in: "version: 1\nfail_on: low\n", want: Config{FailOn: review.SeverityLow, Model: DefaultModel}, wantErr: nil},
		{name: "fail_on none", in: "fail_on: none\nversion: 1\n", want: Config{FailOn: 0, Model: DefaultModel}, wantErr: nil},
		{name: "quoted fail_on", in: "version: 1\nfail_on: \"low\"\n", want: Config{FailOn: review.SeverityLow, Model: DefaultModel}, wantErr: nil},
		{name: "comments", in: "# settings\nversion: 1 # v1\n# end\n", want: Config{FailOn: review.SeverityHigh, Model: DefaultModel}, wantErr: nil},
		{name: "flow mapping", in: "{version: 1, fail_on: none}\n", want: Config{FailOn: 0, Model: DefaultModel}, wantErr: nil},
		{name: "document marker", in: "---\nversion: 1\n", want: Config{FailOn: review.SeverityHigh, Model: DefaultModel}, wantErr: nil},
		{name: "no trailing newline", in: "version: 1", want: Config{FailOn: review.SeverityHigh, Model: DefaultModel}, wantErr: nil},

		{
			name: "suppressions",
			in: "version: 1\nsuppressions:\n  - rule: AGT-006\n    path: docs/examples/\n    reason: \"  Examples, kept on purpose.  \"\n" +
				"  - {rule: gitleaks/not-scanned, path: fixtures/key.pem, reason: a fixture}\n",
			want: Config{FailOn: review.SeverityHigh, Model: DefaultModel, Suppressions: []suppress.Entry{
				{Rule: "AGT-006", Path: "docs/examples/", Reason: "Examples, kept on purpose."},
				{Rule: "gitleaks/not-scanned", Path: "fixtures/key.pem", Reason: "a fixture"},
			}},
			wantErr: nil,
		},
		{name: "no suppressions", in: "version: 1\nsuppressions: []\n", want: Config{FailOn: review.SeverityHigh, Model: DefaultModel, Suppressions: []suppress.Entry{}}, wantErr: nil},
		{name: "at the entry cap", in: "version: 1\nsuppressions:\n" + entries(suppress.MaxEntries), want: Config{FailOn: review.SeverityHigh, Model: DefaultModel, Suppressions: repeated(suppress.MaxEntries)}, wantErr: nil},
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
		{name: "reason model", in: "version: 1\nreason:\n  model: claude-sonnet-5-5\n", want: Config{FailOn: review.SeverityHigh, Model: "claude-sonnet-5-5"}, wantErr: nil},
		{name: "reason flow", in: "version: 1\nreason: {model: claude-opus-5-5-20261101}\n", want: Config{FailOn: review.SeverityHigh, Model: "claude-opus-5-5-20261101"}, wantErr: nil},
		{name: "reason empty mapping", in: "version: 1\nreason: {}\n", want: Config{FailOn: review.SeverityHigh, Model: DefaultModel}, wantErr: nil},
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
		"unknown key":        "version: 1\n" + planted + ": high\n",
		"bad fail_on":        "version: 1\nfail_on: " + planted + "\n",
		"bad version":        "version: " + planted + "\n",
		"anchor name":        "version: 1\nfail_on: &" + planted + " high\n",
		"alias name":         "version: 1\nfail_on: *" + planted + "\n",
		"tag":                "version: !" + planted + " 1\n",
		"syntax":             "version: 1\nfail_on: [" + planted + "\n",
		"syntax quote":       "version: 1\nfail_on: \"" + planted + "\n",
		"scalar":             planted + "\n",
		"two documents":      "version: 1\n---\n" + planted + "\n",
		"duplicate":          "version: 1\nfail_on: high\nfail_on: " + planted + "\n",
		"list":               "- " + planted + "\n",
		"bad indent":         "version: 1\n  " + planted + ": x\n",
		"oversize":           "version: 1\n# " + strings.Repeat(planted, MaxBytes/len(planted)+1) + "\n",
		"reason key":         "version: 1\nreason:\n  " + planted + ": x\n",
		"reason model":       "version: 1\nreason:\n  model: " + planted + "\n",
		"reason scalar":      "version: 1\nreason: " + planted + "\n",
		"suppression rule":   "version: 1\nsuppressions:\n  - {rule: " + planted + ", path: a, reason: r}\n",
		"suppression path":   "version: 1\nsuppressions:\n  - {rule: AGT-001, path: /" + planted + ", reason: r}\n",
		"suppression reason": "version: 1\nsuppressions:\n  - {rule: AGT-001, path: a, reason: \"" + planted + "\\nx\"}\n",
		"suppression key":    "version: 1\nsuppressions:\n  - {" + planted + ": x}\n",
		"suppression scalar": "version: 1\nsuppressions:\n  - " + planted + "\n",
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

// reason.model is held to the pattern pack.Decode checks, or a config could
// name a model that every pack then fails on.
func TestModelPatternIsPacks(t *testing.T) {
	t.Parallel()

	for _, m := range []string{
		"claude-opus-5-5", "claude-a", "claude-opus-5-5-20261101", "claude-3.5", "claude-", "claude-A",
		"claude-opus 5", "gpt-5", "xclaude-a", "claude-a\n", "claude-" + strings.Repeat("a", 60), "claude-" + strings.Repeat("a", 61),
	} {
		if got, want := modelPattern.MatchString(m), pack.ValidModel(m); got != want {
			t.Errorf("%q: config accepts %v, pack accepts %v", m, got, want)
		}
	}

	if !pack.ValidModel(DefaultModel) {
		t.Errorf("DefaultModel %q fails pack.ValidModel", DefaultModel)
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
