package rules

import (
	"embed"
	"path"
	"strings"
)

// docFS holds one markdown page per rule, doc/<ID>.md, for cerberus
// explain. The pages are Cerberus's own text, built into the binary.
//
//go:embed doc/*.md
var docFS embed.FS

// IDs are the rule IDs this package emits, in the order cerberus explain
// lists them.
func IDs() []string {
	return []string{
		AGT001ID, AGT002ID, AGT003ID, AGT004ID, AGT005ID, AGT006ID, AGT007ID, AGT008ID, WFAIID, DEP001ID,
	}
}

// Explain is the page of rule id: front matter with its severity, category,
// stage, incidents, fix and how to suppress it, then what it finds. False
// when id is not a rule this package emits.
func Explain(id string) (string, bool) {
	page, ok := docPages()[id]

	return page, ok
}

// docPages are the embedded pages by the rule ID their file names.
func docPages() map[string]string {
	out := map[string]string{}

	entries, err := docFS.ReadDir("doc")
	if err != nil {
		return out
	}

	for _, e := range entries {
		b, err := docFS.ReadFile(path.Join("doc", e.Name()))
		if err != nil {
			continue
		}

		out[strings.TrimSuffix(e.Name(), ".md")] = string(b)
	}

	return out
}
