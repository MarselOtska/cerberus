package config

import (
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	gotoken "go/token"
	"slices"
	"strconv"
	"strings"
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

// keyConstants are the values of the string constants named key* in
// config.go: every key the parser can name. Read from the source, so a key
// added to the parser is a candidate below without editing this test.
func keyConstants(t *testing.T) []string {
	t.Helper()

	f, err := parser.ParseFile(gotoken.NewFileSet(), "config.go", nil, 0)
	if err != nil {
		t.Fatalf("parse config.go: %v", err)
	}

	var out []string

	ast.Inspect(f, func(n ast.Node) bool {
		vs, ok := n.(*ast.ValueSpec)
		if !ok {
			return true
		}

		for i, name := range vs.Names {
			if v, ok := keyValue(name.Name, vs.Values, i); ok {
				out = append(out, v)
			}
		}

		return false
	})

	if len(out) < 10 {
		t.Fatalf("found only %d key constants: %v", len(out), out)
	}

	return out
}

// keyValue is the string a key* constant holds.
func keyValue(name string, values []ast.Expr, i int) (string, bool) {
	if !strings.HasPrefix(name, "key") || i >= len(values) {
		return "", false
	}

	lit, ok := values[i].(*ast.BasicLit)
	if !ok || lit.Kind != gotoken.STRING {
		return "", false
	}

	v, err := strconv.Unquote(lit.Value)

	return v, err == nil
}

// TestSchemaKeys checks that the JSON Schema names exactly the keys Parse
// reads, at every level. Which keys Parse reads is not written down here: each
// key constant of config.go, and each key the schema names, is put at each
// level of a config, and a key Parse does not refuse as unknown is one it
// reads. So a key added to the parser but not to the schema fails, and so
// does a schema key the parser refuses.
func TestSchemaKeys(t *testing.T) {
	t.Parallel()

	s := Schema()

	levels := []struct {
		path []string
		doc  func(k string) string
	}{
		{nil, func(k string) string { return "version: 1\n" + k + ": x\n" }},
		{[]string{"properties", keyReason}, func(k string) string { return "version: 1\nreason:\n  " + k + ": x\n" }},
		{[]string{"properties", keySuppressions, "items"}, func(k string) string { return "version: 1\nsuppressions:\n  - " + k + ": x\n" }},
		{[]string{"properties", keyRules}, func(k string) string { return "version: 1\nrules:\n  " + k + ": x\n" }},
		{[]string{"properties", keyRules, "properties", keyAGT005}, func(k string) string {
			return "version: 1\nrules:\n  AGT-005:\n    " + k + ": x\n"
		}},
	}

	candidates := keyConstants(t)
	for _, l := range levels {
		candidates = append(candidates, props(t, s, l.path...)...)
	}

	slices.Sort(candidates)
	candidates = slices.Compact(candidates)

	for _, l := range levels {
		var read []string

		for _, k := range candidates {
			_, err := Parse(review.NewUntrusted(l.doc(k)))
			if !errors.Is(err, ErrUnknownKey) {
				read = append(read, k)
			}
		}

		if diff := cmp.Diff(read, props(t, s, l.path...)); diff != "" {
			t.Errorf("%v: keys Parse reads (-) and the schema names (+):\n%s", l.path, diff)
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
