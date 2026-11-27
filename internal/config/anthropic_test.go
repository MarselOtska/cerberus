package config

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

func TestAnthropicFrom(t *testing.T) {
	t.Parallel()

	a, err := anthropicFrom(envOf(map[string]string{"ANTHROPIC_API_KEY": plantedToken}))
	if err != nil || a.Key() != plantedToken {
		t.Fatalf("anthropicFrom = %q, %v", a.Key(), err)
	}

	for name, env := range map[string]map[string]string{
		"unset": {},
		"empty": {"ANTHROPIC_API_KEY": ""},
	} {
		if _, err := anthropicFrom(envOf(env)); !errors.Is(err, ErrAnthropicEnv) {
			t.Errorf("%s: err = %v, want ErrAnthropicEnv", name, err)
		}
	}
}

func TestAnthropicRedactsKey(t *testing.T) {
	t.Parallel()

	a, err := anthropicFrom(envOf(map[string]string{"ANTHROPIC_API_KEY": plantedToken}))
	if err != nil {
		t.Fatal(err)
	}

	var logged bytes.Buffer
	slog.New(slog.NewJSONHandler(&logged, nil)).Info("env", "anthropic", a)
	slog.New(slog.NewTextHandler(&logged, nil)).Info("env", "anthropic", a)

	for name, out := range map[string]string{
		"%v":   fmt.Sprintf("%v", a),
		"%+v":  fmt.Sprintf("%+v", a),
		"%#v":  fmt.Sprintf("%#v", a),
		"&%v":  fmt.Sprintf("%v", &a),
		"slog": logged.String(),
	} {
		if strings.Contains(out, plantedToken) {
			t.Errorf("%s leaks the key: %s", name, out)
		}
	}
}
