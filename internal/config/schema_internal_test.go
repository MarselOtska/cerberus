package config

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/MarselOtska/cerberus/internal/review"
)

// props are the property names of the object schema at path, sorted.
func props(t *testing.T, s map[string]any, path ...string) []string {
	t.Helper()

	node := s
	for _, p := range path {
		next, ok := node[p].(map[string]any)
		if !ok {
			t.Fatalf("schema has no %q under %v", p, path)
		}

		node = next
	}

	if node["additionalProperties"] != false {
		t.Errorf("%v: additionalProperties is not false", path)
	}

	ps, ok := node["properties"].(map[string]any)
	if !ok {
		t.Fatalf("%v: no properties", path)
	}

	out := make([]string, 0, len(ps))
	for k := range ps {
		out = append(out, k)
	}

	slices.Sort(out)

	return out
}

// TestSchemaKeys checks that the JSON Schema names exactly the keys Parse
// reads, at every level, so the editor schema cannot drift from the parser.
func TestSchemaKeys(t *testing.T) {
	t.Parallel()

	s := Schema()

	cases := []struct {
		path []string
		want []string
	}{
		{nil, []string{keyFailOn, keyReason, keyRules, keySuppressions, keyVersion}},
		{[]string{"properties", keyReason}, []string{keyBaseURL, keyModel, keyProvider}},
		{[]string{"properties", keySuppressions, "items"}, []string{keyPath, keyReason, keyRule}},
		{[]string{"properties", keyRules}, []string{keyAGT005}},
		{[]string{"properties", keyRules, "properties", keyAGT005}, []string{keyAllowRemoteMCP}},
	}

	for _, c := range cases {
		want := slices.Sorted(slices.Values(c.want))
		if diff := cmp.Diff(want, props(t, s, c.path...)); diff != "" {
			t.Errorf("%v (-want +got):\n%s", c.path, diff)
		}
	}

	if _, err := json.Marshal(s); err != nil {
		t.Errorf("Marshal: %v", err)
	}
}

// TestSchemaExampleParses checks that the example the schema carries, which
// sets every key, is a config Parse accepts.
func TestSchemaExampleParses(t *testing.T) {
	t.Parallel()

	examples, ok := Schema()["examples"].([]any)
	if !ok || len(examples) != 1 {
		t.Fatalf("schema has no example")
	}

	ex, ok := examples[0].(map[string]any)
	if !ok {
		t.Fatalf("example is not an object")
	}

	// JSON is YAML, so the example is fed to Parse as it is.
	b, err := json.Marshal(ex)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}

	cfg, err := Parse(review.NewUntrusted(string(b)))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	if cfg.Provider != ProviderOpenAI || len(cfg.Suppressions) != 1 || len(cfg.AllowRemoteMCP) != 1 {
		t.Errorf("example did not set every key: %+v", cfg)
	}
}
