package reason

import (
	"crypto/sha256"
	_ "embed" // the system prompt is compiled in, so a run cannot read another
	"encoding/hex"
)

// PromptVersion names the system prompt. Change it with the prompt, and run
// the bench (D11).
const PromptVersion = "reason-v1"

//go:embed prompt/system.md
var systemPrompt string

// SystemPrompt is the prompt every request sends. It holds no per-run data,
// so the API can cache it.
func SystemPrompt() string {
	return systemPrompt
}

// PromptSHA256 is the hex SHA-256 of SystemPrompt, written to model.json so a
// result names the exact prompt that produced it.
func PromptSHA256() string {
	sum := sha256.Sum256([]byte(systemPrompt))

	return hex.EncodeToString(sum[:])
}
