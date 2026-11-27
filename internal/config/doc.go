// Package config reads .cerberus.yaml, the repository's settings for the gate.
//
// The caller reads the file from the base branch, never from the pull request
// head (ADR-0004, threat T5): a change must not loosen the gate that reviews
// it. Parse is strict so that every setting is added on purpose: an unknown or
// repeated key is an error, and so is anything YAML can do beyond plain keys
// and scalars. Anchors and aliases are refused, so a config cannot expand into
// a billion-laughs bomb (T8), and the input is capped before it is parsed.
//
// An error says which line or key is wrong and never quotes the file (T10).
//
// Schema v1:
//
//	version: 1     # required, exactly 1
//	fail_on: high  # optional: high, medium, low or none; the default is high
//	reason:        # optional
//	  model: claude-opus-5-5  # the model Reason asks; this is the default
//
// This is also the only package that may read the environment.
package config
