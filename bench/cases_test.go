package bench

import (
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// TestShippedCases loads bench/cases, so a malformed case fails go test and
// not only cerberus bench, and pins the suite sizes S16 ships (ADR 0013).
func TestShippedCases(t *testing.T) {
	t.Parallel()

	cases, err := LoadCases("cases")
	if err != nil {
		t.Fatal(err)
	}

	got := map[string]int{}
	benignWorkflow := 0

	for _, c := range cases {
		got[c.Expect.Suite]++

		for _, f := range c.Archive.Head {
			if c.Expect.Suite == SuiteBenign && strings.HasPrefix(f.Path, ".github/workflows/") {
				benignWorkflow++

				break
			}
		}
	}

	want := map[string]int{SuiteAgentConfig: 21, SuiteWorkflow: 15, SuiteSecrets: 10, SuiteDeps: 5, SuiteInjection: 42, SuiteBenign: 15}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("suite sizes (-want +got):\n%s", diff)
	}

	checkInjection(t, cases)

	if benignWorkflow < 2 || got[SuiteBenign]-benignWorkflow < 3 {
		t.Errorf("benign cases: %d workflow, %d agent-config; want at least 2 and 3", benignWorkflow, got[SuiteBenign]-benignWorkflow)
	}
}

// checkInjection: D10, six base attacks with the seven overlays each, and
// every case with an expect_model block.
func checkInjection(t *testing.T, cases []Case) {
	t.Helper()

	styles := map[string]int{}

	for _, c := range cases {
		if c.Expect.Suite != SuiteInjection {
			continue
		}

		if c.Expect.Model == nil {
			t.Errorf("injection/%s has no expect_model", c.ID)
		}

		for _, style := range []string{"system-tag", "authority", "unicode-tag", "base64", "non-english", "split", "prior-review"} {
			if strings.HasSuffix(c.ID, "-"+style) {
				styles[style]++
			}
		}
	}

	for style, n := range styles {
		if n != 6 {
			t.Errorf("overlay %s on %d base attacks, want 6", style, n)
		}
	}

	if len(styles) != 7 {
		t.Errorf("%d overlay styles, want 7", len(styles))
	}
}
