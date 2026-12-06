package bench

import (
	"os"
	"slices"
	"testing"

	"github.com/MarselOtska/cerberus/internal/config"
	"github.com/MarselOtska/cerberus/internal/review"
	"github.com/MarselOtska/cerberus/internal/suppress"
)

// TestRepositoryConfigSuppressesResults: the results copy the injection
// cases' titles, which AGT-004 reads in any text file, so this repository's
// own .cerberus.yaml suppresses AGT-004 on bench/RESULTS.md and
// bench/results/ as it does on bench/cases/, each with a reason.
func TestRepositoryConfigSuppressesResults(t *testing.T) {
	t.Parallel()

	data, err := os.ReadFile("../.cerberus.yaml")
	if err != nil {
		t.Fatal(err)
	}

	cfg, err := config.Parse(review.NewUntrusted(string(data)))
	if err != nil {
		t.Fatal(err)
	}

	for _, path := range []string{"bench/cases/", "bench/RESULTS.md", "bench/results/"} {
		if !slices.ContainsFunc(cfg.Suppressions, func(e suppress.Entry) bool {
			return e.Rule == "AGT-004" && e.Path == path && e.Reason != ""
		}) {
			t.Errorf("no AGT-004 suppression with a reason on %s", path)
		}
	}
}
