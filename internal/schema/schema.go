// Package schema emits the files the docs site reads from Go (ADR 0015): the
// rules catalogue, JSON Schema for it and for the bench results, and the
// .cerberus.yaml schema the site publishes. A test fails when a committed
// copy is stale, and the site's contract test parses the same files with its
// Zod schemas, so a change on either side that breaks the other fails CI.
package schema

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"

	"github.com/MarselOtska/cerberus/bench"
	"github.com/MarselOtska/cerberus/internal/config"
	"github.com/MarselOtska/cerberus/internal/rules"
)

// ErrType means a Go type has a kind For does not map to JSON Schema.
var ErrType = errors.New("no JSON Schema for this kind")

const draft = "https://json-schema.org/draft/2020-12/schema"

// For is the JSON Schema of the JSON encoding/json writes for t: structs
// by their json tags, with every field that has no omitempty required and
// no other property allowed; slices as arrays or null, since a nil slice is
// written as null; pointers as what they point to, strings, booleans and
// integers. Maps, floats, interfaces, embedded structs and omitzero fields
// are an error, so a field the site has no schema for cannot slip in.
func For(t reflect.Type) (map[string]any, error) {
	switch t.Kind() { //nolint:exhaustive // every other kind is the default's error.
	case reflect.String:
		return map[string]any{"type": "string"}, nil
	case reflect.Bool:
		return map[string]any{"type": "boolean"}, nil
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return map[string]any{"type": "integer"}, nil
	case reflect.Pointer:
		return For(t.Elem())
	case reflect.Slice:
		items, err := For(t.Elem())
		if err != nil {
			return nil, err
		}

		// encoding/json writes a nil slice as null.
		return map[string]any{"type": []string{"array", "null"}, "items": items}, nil
	case reflect.Struct:
		return forStruct(t)
	default:
		return nil, fmt.Errorf("%s: %w", t, ErrType)
	}
}

func forStruct(t reflect.Type) (map[string]any, error) {
	props := map[string]any{}
	required := []string{}

	for f := range t.Fields() {
		name, optional, ok, err := jsonField(f)
		if err != nil {
			return nil, fmt.Errorf("%s.%s: %w", t.Name(), f.Name, err)
		}

		if !ok {
			continue
		}

		s, err := For(f.Type)
		if err != nil {
			return nil, fmt.Errorf("%s.%s: %w", t.Name(), f.Name, err)
		}

		props[name] = s

		if !optional {
			required = append(required, name)
		}
	}

	return map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"required":             required,
		"properties":           props,
	}, nil
}

// jsonField is a field's JSON name and whether omitempty makes it optional;
// ok is false for a field encoding/json skips.
func jsonField(f reflect.StructField) (string, bool, bool, error) {
	if f.Anonymous {
		// encoding/json flattens an embedded struct's fields into this one.
		return "", false, false, fmt.Errorf("embedded: %w", ErrType)
	}

	name, opts, _ := strings.Cut(f.Tag.Get("json"), ",")
	if !f.IsExported() || name == "-" {
		return "", false, false, nil
	}

	opts = "," + opts + ","
	if strings.Contains(opts, ",omitzero,") {
		return "", false, false, fmt.Errorf("omitzero: %w", ErrType)
	}

	if name == "" {
		name = f.Name
	}

	return name, strings.Contains(opts, ",omitempty,"), true, nil
}

// document adds the draft, a title and a description to a root schema.
func document(s map[string]any, title, desc string) map[string]any {
	s["$schema"] = draft
	s["title"] = title
	s["description"] = desc

	return s
}

// Files are the generated files by their path from the repository root.
func Files() (map[string][]byte, error) {
	cat, err := rules.Catalogue()
	if err != nil {
		return nil, fmt.Errorf("rules catalogue: %w", err)
	}

	doc, err := For(reflect.TypeFor[rules.Doc]())
	if err != nil {
		return nil, err
	}

	rulesSchema := document(map[string]any{"type": "array", "items": doc},
		"Cerberus rules catalogue", "site/schema/rules.json: one entry per rule, from internal/rules/doc/<id>.md.")

	report, err := For(reflect.TypeFor[bench.Report]())
	if err != nil {
		return nil, err
	}

	benchSchema := document(report,
		"CerberusBench results", "bench/results/deterministic.json and bench/results/model.json, as cerberus bench --json writes them.")

	out := map[string][]byte{}

	for name, v := range map[string]any{
		"site/schema/rules.json":           cat,
		"site/schema/rules.schema.json":    rulesSchema,
		"site/schema/bench.schema.json":    benchSchema,
		"site/public/schema/cerberus.json": config.Schema(),
	} {
		b, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}

		out[name] = append(b, '\n')
	}

	return out, nil
}
