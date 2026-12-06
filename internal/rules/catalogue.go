package rules

import (
	"errors"
	"fmt"
	"strings"

	"github.com/MarselOtska/cerberus/internal/review"
)

// ErrPage means a rule's page is missing, or its front matter or heading
// does not read.
var ErrPage = errors.New("rule page does not read")

// Doc is one rule in the catalogue the docs site reads (ADR 0015): the front
// matter of doc/<ID>.md and the title its heading gives. The site renders
// the page's body from the same file, so the body is not repeated here.
type Doc struct {
	ID         string   `json:"id"`
	Title      string   `json:"title"`
	Severities []string `json:"severities"`
	Category   string   `json:"category"`
	Stage      string   `json:"stage"`
	Incidents  []string `json:"incidents"`
	Fix        string   `json:"fix"`
	Suppress   string   `json:"suppress"`
	// Source is the page's path from the repository root.
	Source string `json:"source"`
}

// Catalogue is every rule's Doc, in the order IDs gives. The pages are this
// package's own embedded text, so an error means a page is broken, which
// TestExplainPages also catches.
func Catalogue() ([]Doc, error) {
	pages := docPages()
	out := make([]Doc, 0, len(IDs()))

	for _, id := range IDs() {
		page, ok := pages[id]
		if !ok {
			return nil, fmt.Errorf("%s: %w", id, ErrPage)
		}

		d, err := readDoc(id, page)
		if err != nil {
			return nil, err
		}

		out = append(out, d)
	}

	return out, nil
}

func readDoc(id, page string) (Doc, error) {
	fm := readFrontMatter(splitLines(review.NewUntrusted(page)))
	if fm.read != readOK || fm.doc.kind != yMap {
		return Doc{}, fmt.Errorf("%s: front matter: %w", id, ErrPage)
	}

	text := func(key string) string {
		v, _ := fm.doc.get(key)
		if v.kind != yScalar {
			return ""
		}

		return v.text
	}

	incidents, _ := fm.doc.get("incidents")

	prefix := "\n# " + id + ": "

	_, rest, ok := strings.Cut(page, prefix)
	if !ok {
		return Doc{}, fmt.Errorf("%s: heading: %w", id, ErrPage)
	}

	title, _, _ := strings.Cut(rest, "\n")

	severities := []string{}
	for s := range strings.SplitSeq(text("severity"), ",") {
		if s = strings.TrimSpace(s); s != "" {
			severities = append(severities, s)
		}
	}

	return Doc{
		ID:         id,
		Title:      strings.TrimSpace(title),
		Severities: severities,
		Category:   text("category"),
		Stage:      text("stage"),
		Incidents:  append([]string{}, incidents.strings()...),
		Fix:        text("fix"),
		Suppress:   text("suppress"),
		Source:     "internal/rules/doc/" + id + ".md",
	}, nil
}
