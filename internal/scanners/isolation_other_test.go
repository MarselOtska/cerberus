//go:build !linux && !darwin

package scanners

import (
	"errors"
	"testing"
)

// Without a sandbox backend (Windows and the rest), --require-sandbox must
// refuse the run, never fall back to unconfined scanners.
func TestRequireIsolationFailsClosed(t *testing.T) {
	t.Parallel()

	if err := RequireIsolation(); !errors.Is(err, ErrSandboxDegraded) {
		t.Errorf("RequireIsolation() error = %v, want %v", err, ErrSandboxDegraded)
	}
}
