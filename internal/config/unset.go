package config

import (
	"fmt"
	"os"
)

// UnsetModelKeys takes ANTHROPIC_API_KEY and OPENAI_API_KEY out of this
// process's environment, so no process it starts after this inherits one.
// A bench model run calls it once it has read its key: it scans case
// repositories in the same process that holds the key (ADR 0014), and git
// and the scanners must not see it.
func UnsetModelKeys() error {
	for _, name := range []string{"ANTHROPIC_API_KEY", "OPENAI_API_KEY"} {
		if err := os.Unsetenv(name); err != nil {
			return fmt.Errorf("config: %w", err)
		}
	}

	return nil
}
