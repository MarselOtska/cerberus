package schema_test

import (
	"bytes"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/MarselOtska/cerberus/internal/schema"
)

//nolint:gochecknoglobals // the test flag, read once.
var update = flag.Bool("update", false, "rewrite the generated site files")

type inner struct {
	N int64 `json:"n"`
}

type sample struct {
	Name  string   `json:"name"`
	OK    bool     `json:"ok"`
	Count int      `json:"count"`
	Tags  []string `json:"tags"`
	Inner inner    `json:"inner"`
	Many  []inner  `json:"many"`
	Opt   *inner   `json:"opt,omitempty"`
	Note  string   `json:"note,omitempty"`
	Skip  string   `json:"-"`
}

type withMap struct {
	M map[string]int `json:"m"`
}

type withEmbedded struct {
	inner

	Name string `json:"name"`
}

type withOmitZero struct {
	N int `json:"n,omitzero"`
}

func TestFor(t *testing.T) {
	t.Parallel()

	nullableArray := []string{"array", "null"}

	innerSchema := map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"required":             []string{"n"},
		"properties":           map[string]any{"n": map[string]any{"type": "integer"}},
	}

	want := map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"required":             []string{"name", "ok", "count", "tags", "inner", "many"},
		"properties": map[string]any{
			"name":  map[string]any{"type": "string"},
			"ok":    map[string]any{"type": "boolean"},
			"count": map[string]any{"type": "integer"},
			"tags":  map[string]any{"type": nullableArray, "items": map[string]any{"type": "string"}},
			"inner": innerSchema,
			"many":  map[string]any{"type": nullableArray, "items": innerSchema},
			"opt":   innerSchema,
			"note":  map[string]any{"type": "string"},
		},
	}

	got, err := schema.For(reflect.TypeFor[sample]())
	if err != nil {
		t.Fatalf("For: %v", err)
	}

	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("(-want +got):\n%s", diff)
	}

	// encoding/json writes a nil slice as null, so a slice may be null.
	// Embedded structs flatten and omitzero drops zero values, neither of
	// which For models, so both are refused rather than described wrongly.
	for name, typ := range map[string]reflect.Type{
		"map":      reflect.TypeFor[withMap](),
		"embedded": reflect.TypeFor[withEmbedded](),
		"omitzero": reflect.TypeFor[withOmitZero](),
	} {
		if _, err := schema.For(typ); !errors.Is(err, schema.ErrType) {
			t.Errorf("%s: err %v, want ErrType", name, err)
		}
	}
}

// TestSiteFiles checks that the files the docs site reads are what the Go
// code emits now. Run `just schema` to rewrite them after a change.
func TestSiteFiles(t *testing.T) {
	t.Parallel()

	files, err := schema.Files()
	if err != nil {
		t.Fatalf("Files: %v", err)
	}

	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}

	slices.Sort(names)

	wantNames := []string{
		"site/public/schema/cerberus.json",
		"site/schema/bench.schema.json",
		"site/schema/rules.json",
		"site/schema/rules.schema.json",
	}
	if diff := cmp.Diff(wantNames, names); diff != "" {
		t.Fatalf("names (-want +got):\n%s", diff)
	}

	for _, name := range names {
		checkFile(t, name, files[name])
	}
}

// checkFile compares one generated file with its committed copy, or with
// -update writes it.
func checkFile(t *testing.T, name string, want []byte) {
	t.Helper()

	path := filepath.Join("..", "..", filepath.FromSlash(name))

	if *update {
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatalf("mkdir: %v", err)
		}

		if err := os.WriteFile(path, want, 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}

		return
	}

	got, err := os.ReadFile(path)
	if err != nil {
		t.Errorf("%s: %v; run just schema", name, err)

		return
	}

	if !bytes.Equal(got, want) {
		t.Errorf("%s is stale; run just schema", name)
	}
}
