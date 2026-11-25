package app

import (
	"context"
	"errors"
	"fmt"
	"io/fs"

	"github.com/MarselOtska/cerberus/internal/config"
	"github.com/MarselOtska/cerberus/internal/gitrepo"
)

// configPath is the repository's config file, at the root of the base tip.
const configPath = ".cerberus.yaml"

// loadConfig reads .cerberus.yaml from base, the base tip, and never from head
// or the merge base: a change must not loosen the gate that reviews it
// (ADR-0004, threat T5). No file means the defaults. A symlink or a submodule
// in its place, a failed read, or a file that does not parse ends the scan
// (D6): a broken config is not taken for no config. Every error comes with
// the defaults, not the zero Config, which would be advise mode.
func loadConfig(ctx context.Context, base *gitrepo.Tree) (config.Config, error) {
	data, err := base.RegularFile(configPath)
	if errors.Is(err, fs.ErrNotExist) {
		return config.Default(), nil
	}

	if err != nil {
		// A timeout reaches the tree as a broken pipe; name the real cause.
		if ctxErr := ctx.Err(); ctxErr != nil {
			return config.Default(), fmt.Errorf("scan: %w", ctxErr)
		}

		return config.Default(), fmt.Errorf("base %s: %w", configPath, err)
	}

	cfg, err := config.Parse(data)
	if err != nil {
		return config.Default(), fmt.Errorf("base %s: %w", configPath, err)
	}

	return cfg, nil
}
