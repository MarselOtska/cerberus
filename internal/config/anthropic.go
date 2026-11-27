package config

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
)

// ErrAnthropicEnv means the environment lacks the model key.
var ErrAnthropicEnv = errors.New("Anthropic environment incomplete")

// Anthropic is what the Reason job's model client reads from the
// environment. The key is unexported and redacted from every way of
// printing the value, as with GitHub's token.
type Anthropic struct {
	key string
}

// Key is the value of ANTHROPIC_API_KEY. Pass it to the model client and
// nowhere else.
func (a Anthropic) Key() string {
	return a.key
}

// String leaves the key out.
func (a Anthropic) String() string {
	return "Anthropic{key: [redacted]}"
}

// GoString is String, so %#v redacts the key too.
func (a Anthropic) GoString() string {
	return a.String()
}

// LogValue leaves the key out of slog output.
func (a Anthropic) LogValue() slog.Value {
	return slog.GroupValue(slog.String("key", "[redacted]"))
}

// AnthropicEnv reads ANTHROPIC_API_KEY, which is required.
func AnthropicEnv() (Anthropic, error) {
	return anthropicFrom(os.Getenv)
}

func anthropicFrom(getenv func(string) string) (Anthropic, error) {
	a := Anthropic{key: getenv("ANTHROPIC_API_KEY")}
	if a.key == "" {
		return Anthropic{}, fmt.Errorf("%w: ANTHROPIC_API_KEY is not set", ErrAnthropicEnv)
	}

	return a, nil
}
