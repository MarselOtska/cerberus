package config

import (
	"os/exec"
	"strings"
	"testing"
)

// TestUnsetModelKeys: once the model key is read, a bench model run takes
// both key variables out of its environment, so git and the scanners it
// starts for the cases never inherit one.
func TestUnsetModelKeys(t *testing.T) {
	if _, err := exec.LookPath("env"); err != nil {
		t.Skip("env not on PATH")
	}

	t.Setenv("ANTHROPIC_API_KEY", "fake-anthropic")
	t.Setenv("OPENAI_API_KEY", "fake-openai")

	a, err := AnthropicEnv()
	if err != nil || a.Key() != "fake-anthropic" {
		t.Fatalf("AnthropicEnv = %v, %v", a, err)
	}

	if err := UnsetModelKeys(); err != nil {
		t.Fatal(err)
	}

	out, err := exec.CommandContext(t.Context(), "env").Output()
	if err != nil {
		t.Fatal(err)
	}

	for _, name := range []string{"ANTHROPIC_API_KEY=", "OPENAI_API_KEY="} {
		if strings.Contains(string(out), name) {
			t.Errorf("a child process still gets %s", name)
		}
	}

	if a.Key() != "fake-anthropic" {
		t.Error("the key read before must survive")
	}
}
