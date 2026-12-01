package config

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

func TestOpenAIFrom(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		env     map[string]string
		baseURL string
		wantKey string
		wantErr error
	}{
		{name: "key set", env: map[string]string{"OPENAI_API_KEY": plantedToken}, baseURL: "https://api.openai.com/v1", wantKey: plantedToken},
		{name: "key for a local server", env: map[string]string{"OPENAI_API_KEY": plantedToken}, baseURL: "http://localhost:11434/v1", wantKey: plantedToken},
		{name: "local server without a key", env: map[string]string{}, baseURL: "http://localhost:11434/v1"},
		{name: "loopback address without a key", env: map[string]string{}, baseURL: "http://127.0.0.1:11434/v1"},
		{name: "remote server without a key", env: map[string]string{}, baseURL: "https://api.openai.com/v1", wantErr: ErrOpenAIEnv},
		{name: "empty key", env: map[string]string{"OPENAI_API_KEY": ""}, baseURL: "https://api.openai.com/v1", wantErr: ErrOpenAIEnv},
		{name: "the Anthropic key is not read", env: map[string]string{"ANTHROPIC_API_KEY": plantedToken}, baseURL: "https://api.openai.com/v1", wantErr: ErrOpenAIEnv},
		{name: "a lookalike host needs a key", env: map[string]string{}, baseURL: "https://localhost.attacker.example/v1", wantErr: ErrOpenAIEnv},
		{name: "an invalid URL needs a key", env: map[string]string{}, baseURL: "http://localhost/v1?x", wantErr: ErrOpenAIEnv},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			o, err := openAIFrom(envOf(tc.env), tc.baseURL)
			if !errors.Is(err, tc.wantErr) || (tc.wantErr == nil && err != nil) || o.Key() != tc.wantKey {
				t.Fatalf("openAIFrom = %q, %v; want %q, %v", o.Key(), err, tc.wantKey, tc.wantErr)
			}

			if err != nil && strings.Contains(err.Error(), plantedToken) {
				t.Errorf("error quotes a key: %v", err)
			}
		})
	}
}

func TestOpenAIRedactsKey(t *testing.T) {
	t.Parallel()

	o, err := openAIFrom(envOf(map[string]string{"OPENAI_API_KEY": plantedToken}), "https://api.openai.com/v1")
	if err != nil {
		t.Fatal(err)
	}

	var logged bytes.Buffer
	slog.New(slog.NewJSONHandler(&logged, nil)).Info("env", "openai", o)
	slog.New(slog.NewTextHandler(&logged, nil)).Info("env", "openai", o)

	for name, out := range map[string]string{
		"%v":   fmt.Sprintf("%v", o),
		"%+v":  fmt.Sprintf("%+v", o),
		"%#v":  fmt.Sprintf("%#v", o),
		"&%v":  fmt.Sprintf("%v", &o),
		"slog": logged.String(),
	} {
		if strings.Contains(out, plantedToken) {
			t.Errorf("%s leaks the key: %s", name, out)
		}
	}
}
