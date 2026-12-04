package rules

import (
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/MarselOtska/cerberus/internal/decide"
	"github.com/MarselOtska/cerberus/internal/review"
)

// pageKeys are the front matter keys every rule page has, in order.
func pageKeys() []string {
	return []string{"id", "severity", "category", "stage", "incidents", "fix", "suppress"}
}

// TestExplainPages checks that every rule ID has a page whose front matter
// has every key, names the ID, and gives the stage decide uses.
func TestExplainPages(t *testing.T) {
	t.Parallel()

	for _, id := range IDs() {
		t.Run(id, func(t *testing.T) {
			t.Parallel()

			page, ok := Explain(id)
			if !ok {
				t.Fatalf("no page")
			}

			if !strings.Contains(page, "\n# "+id+": ") {
				t.Errorf("no heading that names %s", id)
			}

			checkFrontMatter(t, id, page)
		})
	}
}

// checkFrontMatter checks a page's front matter: every key in order, the
// rule's ID and stage, a value for each text key and a list of incidents.
func checkFrontMatter(t *testing.T, id, page string) {
	t.Helper()

	fm := readFrontMatter(splitLines(review.NewUntrusted(page)))
	if fm.read != readOK || fm.doc.kind != yMap {
		t.Fatalf("front matter does not read: %v", fm.read)
	}

	if diff := cmp.Diff(pageKeys(), fm.doc.keys); diff != "" {
		t.Errorf("keys (-want +got):\n%s", diff)
	}

	stage := "stable"
	if decide.Experimental(id) {
		stage = "experimental"
	}

	want := map[string]string{"id": id, "stage": stage}

	for _, key := range pageKeys() {
		v, _ := fm.doc.get(key)

		switch {
		case key == "incidents":
			if v.kind != yList {
				t.Errorf("incidents is not a list")
			}
		case want[key] != "" && v.text != want[key]:
			t.Errorf("%s: got %q, want %q", key, v.text, want[key])
		case v.kind != yScalar || strings.TrimSpace(v.text) == "":
			t.Errorf("%s is empty", key)
		}
	}
}

// TestExplainNamesRegistered checks that every page is for a rule ID the
// package emits, and that IDs lists each once.
func TestExplainNamesRegistered(t *testing.T) {
	t.Parallel()

	ids := IDs()

	pages := docPages()
	if len(pages) != len(ids) {
		t.Errorf("%d pages for %d rule IDs", len(pages), len(ids))
	}

	for id := range pages {
		if !slices.Contains(ids, id) {
			t.Errorf("page %s names no registered rule", id)
		}
	}

	sorted := slices.Clone(ids)
	slices.Sort(sorted)

	if len(slices.Compact(sorted)) != len(ids) {
		t.Errorf("IDs lists a rule twice: %v", ids)
	}

	if _, ok := Explain("AGT-999"); ok {
		t.Errorf("Explain gave a page for an unknown ID")
	}
}
