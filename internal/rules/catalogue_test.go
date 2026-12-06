package rules_test

import (
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/MarselOtska/cerberus/internal/decide"
	"github.com/MarselOtska/cerberus/internal/rules"
)

// TestCatalogue checks that the catalogue has one entry per rule ID, in the
// order IDs gives, each read from its page.
func TestCatalogue(t *testing.T) {
	t.Parallel()

	cat, err := rules.Catalogue()
	if err != nil {
		t.Fatalf("Catalogue: %v", err)
	}

	got := make([]string, 0, len(cat))
	for _, d := range cat {
		got = append(got, d.ID)
	}

	if diff := cmp.Diff(rules.IDs(), got); diff != "" {
		t.Fatalf("IDs (-want +got):\n%s", diff)
	}

	for _, d := range cat {
		stage := "stable"
		if decide.Experimental(d.ID) {
			stage = "experimental"
		}

		switch {
		case d.Stage != stage:
			t.Errorf("%s: stage %q, want %q", d.ID, d.Stage, stage)
		case d.Title == "", d.Category == "", d.Fix == "", d.Suppress == "":
			t.Errorf("%s: an empty field: %+v", d.ID, d)
		case len(d.Severities) == 0:
			t.Errorf("%s: no severities", d.ID)
		case d.Incidents == nil:
			t.Errorf("%s: incidents is nil, want a list", d.ID)
		case d.Source != "internal/rules/doc/"+d.ID+".md":
			t.Errorf("%s: source %q", d.ID, d.Source)
		}
	}
}

// TestCatalogueAGT001 pins one entry field by field.
func TestCatalogueAGT001(t *testing.T) {
	t.Parallel()

	cat, err := rules.Catalogue()
	if err != nil {
		t.Fatalf("Catalogue: %v", err)
	}

	want := rules.Doc{
		ID:         "AGT-001",
		Title:      "hidden content in agent instructions and pull request text",
		Severities: []string{"medium", "high", "critical"},
		Category:   "hidden content",
		Stage:      "stable",
		Incidents:  []string{},
		Fix:        "Remove the hidden characters or the hidden markdown, or write the text where a reviewer sees it.",
		Suppress:   cat[0].Suppress,
		Source:     "internal/rules/doc/AGT-001.md",
	}

	if diff := cmp.Diff(want, cat[0]); diff != "" {
		t.Errorf("AGT-001 (-want +got):\n%s", diff)
	}
}
