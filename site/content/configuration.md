---
title: Configuration
description: Every .cerberus.yaml key, generated from the JSON Schema that Go emits from internal/config.
---

`.cerberus.yaml` sits at the repository root and is read from the base branch only (ADR 0004). Unknown keys, duplicate keys, anchors, aliases and tags are errors, and so is a file over 64 KiB. The table below is generated from the JSON Schema that `internal/config` emits, which a Go test holds to the keys the parser reads: it puts every key constant of the parser, and every key the schema names, at each level of a config, and fails unless the schema names exactly the keys the parser does not refuse. The parser is still the authority: it also checks what a schema cannot say, such as a rule ID Cerberus emits, or that provider `openai` needs `base_url` and `model`.

The schema is published at [/schema/cerberus.json](/schema/cerberus.json) for editor autocomplete.
