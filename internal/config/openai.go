package config

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
)

// ErrOpenAIEnv means the environment lacks the model key for a server that
// is not on this machine.
var ErrOpenAIEnv = errors.New("OpenAI environment incomplete")

// OpenAI is what the Reason job's OpenAI-compatible client reads from the
// environment. The key is unexported and redacted from every way of
// printing the value, as with Anthropic's.
type OpenAI struct {
	key string
}

// Key is the value of OPENAI_API_KEY, empty for a local server run without
// one. Pass it to the model client and nowhere else.
func (o OpenAI) Key() string {
	return o.key
}

// String leaves the key out.
func (o OpenAI) String() string {
	return "OpenAI{key: [redacted]}"
}

// GoString is String, so %#v redacts the key too.
func (o OpenAI) GoString() string {
	return o.String()
}

// LogValue leaves the key out of slog output.
func (o OpenAI) LogValue() slog.Value {
	return slog.GroupValue(slog.String("key", "[redacted]"))
}

// OpenAIEnv reads OPENAI_API_KEY for the server at baseURL. The key is
// required unless the server's host is a loopback literal (IsLoopbackURL):
// a local Ollama needs none, and an empty key is then not sent.
func OpenAIEnv(baseURL string) (OpenAI, error) {
	return openAIFrom(os.Getenv, baseURL)
}

func openAIFrom(getenv func(string) string, baseURL string) (OpenAI, error) {
	o := OpenAI{key: getenv("OPENAI_API_KEY")}
	if o.key == "" && !IsLoopbackURL(baseURL) {
		return OpenAI{}, fmt.Errorf("%w: OPENAI_API_KEY is not set, and base_url is not on this machine", ErrOpenAIEnv)
	}

	return o, nil
}
