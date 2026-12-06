package config

import (
	"strconv"

	"github.com/MarselOtska/cerberus/internal/suppress"
)

// SchemaID is the published Schema's path in the repository; the docs site also
// serves it at /schema/cerberus.json (ADR 0015).
const SchemaID = "https://raw.githubusercontent.com/MarselOtska/cerberus/main/site/public/schema/cerberus.json"

// Schema is the JSON Schema (draft 2020-12) of .cerberus.yaml v1, for editor
// autocomplete and for the docs site's configuration page. It is built from
// the same key constants Parse reads, and a test holds the two to the same
// keys. Parse stays the authority: it also checks what a schema cannot say,
// such as a rule ID Cerberus emits or that provider openai needs base_url.
func Schema() map[string]any {
	str := func(desc string, extra ...any) map[string]any {
		m := map[string]any{"type": "string", "description": desc}
		for i := 0; i+1 < len(extra); i += 2 {
			if k, ok := extra[i].(string); ok {
				m[k] = extra[i+1]
			}
		}

		return m
	}

	return map[string]any{
		"$schema":              "https://json-schema.org/draft/2020-12/schema",
		"$id":                  SchemaID,
		"title":                ".cerberus.yaml",
		"description":          "Cerberus configuration, read from the base branch only (ADR 0004). Unknown keys are an error.",
		"type":                 "object",
		"additionalProperties": false,
		"required":             []any{keyVersion},
		"properties": map[string]any{
			keyVersion: map[string]any{
				"description": "Schema version. Must be 1.",
				"const":       1,
			},
			keyFailOn: str("The lowest severity that fails the check. none is advise mode. Default high.",
				"enum", []any{"high", "medium", "low", "none"}, "default", "high"),
			keyReason: map[string]any{
				"description":          "The model review. provider openai needs base_url and model; base_url is for provider openai only.",
				"type":                 "object",
				"additionalProperties": false,
				"properties": map[string]any{
					keyModel: str("The model Reason asks. For anthropic: claude- then 1 to 60 of a-z, 0-9, . and -. For openai: a name such as llama3.1:8b.",
						"default", DefaultModel, "maxLength", 128),
					keyProvider: str("anthropic, the default, or openai for any OpenAI-compatible server (ADR 0010).",
						"enum", []any{ProviderAnthropic, ProviderOpenAI}, "default", ProviderAnthropic),
					keyBaseURL: str("The API root of an OpenAI-compatible server: https, or http to localhost, 127.0.0.1 or [::1]; no user, query or fragment.",
						"maxLength", MaxBaseURL, "pattern", "^https?://"),
				},
			},
			keySuppressions: map[string]any{
				"description": "Findings to suppress, each for one rule and one path or directory prefix, with a reason (ADR 0009).",
				"type":        "array",
				"maxItems":    suppress.MaxEntries,
				"items": map[string]any{
					"type":                 "object",
					"additionalProperties": false,
					"required":             []any{keyRule, keyPath, keyReason},
					"properties": map[string]any{
						keyRule: str("A rule ID Cerberus emits, such as AGT-002 or zizmor/excessive-permissions.",
							"minLength", 1, "maxLength", suppress.MaxRuleBytes),
						keyPath: str("A repository-relative file path, or a directory prefix ending in /.",
							"minLength", 1, "maxLength", suppress.MaxPathBytes),
						keyReason: str("Why the finding is accepted: 1 to "+strconv.Itoa(suppress.MaxReasonRunes)+" characters on one line.",
							"minLength", 1, "maxLength", suppress.MaxReasonRunes),
					},
				},
			},
			keyRules: map[string]any{
				"description":          "Per-rule settings.",
				"type":                 "object",
				"additionalProperties": false,
				"properties": map[string]any{
					keyAGT005: map[string]any{
						"description":          "MCP configuration rule.",
						"type":                 "object",
						"additionalProperties": false,
						"properties": map[string]any{
							keyAllowRemoteMCP: map[string]any{
								"description": "Hosts a remote MCP server may be on without a finding, matched exactly: lowercase, no scheme, port, wildcard or trailing dot.",
								"type":        "array",
								"maxItems":    MaxHosts,
								"uniqueItems": true,
								"items": str("A host name.", "maxLength", 253,
									"pattern", `^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$`),
							},
						},
					},
				},
			},
		},
		"examples": []any{
			map[string]any{
				keyVersion: 1,
				keyFailOn:  "medium",
				keyReason: map[string]any{
					keyProvider: ProviderOpenAI,
					keyBaseURL:  "http://localhost:11434/v1",
					keyModel:    "qwen2.5-coder:32b",
				},
				keySuppressions: []any{
					map[string]any{keyRule: "AGT-004", keyPath: "testdata/", keyReason: "Fixtures that hold prompt injection on purpose."},
				},
				keyRules: map[string]any{
					keyAGT005: map[string]any{keyAllowRemoteMCP: []any{"mcp.example.com"}},
				},
			},
		},
	}
}
