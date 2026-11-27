package config

import (
	"errors"
	"testing"

	"github.com/MarselOtska/cerberus/internal/review"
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
			if cfg != Default() {
				t.Fatalf("Parse() = %+v with an error, want Default()", cfg)
			}

			if !isSentinel(err) {
				t.Fatalf("Parse() error %v wraps no sentinel", err)
			}

			return
		}

		name, ok := names[cfg.FailOn]
		if !ok || !modelPattern.MatchString(cfg.Model) {
			t.Fatalf("Parse() = %+v, not a threshold and a model the file can set", cfg)
		}

		again, err := Parse(review.NewUntrusted("version: 1\nfail_on: " + name + "\nreason:\n  model: " + cfg.Model + "\n"))
		if err != nil || again != cfg {
			t.Fatalf("round trip: Parse(render of %+v) = %+v, %v", cfg, again, err)
		}
	})
}

// isSentinel reports whether err wraps one of the errors Parse documents.
func isSentinel(err error) bool {
	for _, s := range []error{
		ErrTooLarge, ErrSyntax, ErrDocuments, ErrAnchor, ErrTag, ErrNotMapping,
		ErrUnknownKey, ErrDuplicateKey, ErrMissingVersion, ErrVersion, ErrFailOn, ErrModel,
	} {
		if errors.Is(err, s) {
			return true
		}
	}

	return false
}
