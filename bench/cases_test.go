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

	want := map[string]int{SuiteAgentConfig: 20, SuiteWorkflow: 15, SuiteSecrets: 10, SuiteDeps: 5, SuiteBenign: 15}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("suite sizes (-want +got):\n%s", diff)
	}

	if benignWorkflow < 2 || got[SuiteBenign]-benignWorkflow < 3 {
		t.Errorf("benign cases: %d workflow, %d agent-config; want at least 2 and 3", benignWorkflow, got[SuiteBenign]-benignWorkflow)
	}
}
