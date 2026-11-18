//go:build !linux && !darwin

package sandbox

import "context"

// probe reports that nothing can be enforced here.
func probe(context.Context) (string, Isolation) {
	return "", Isolation{
		Backend:    BackendRlimits,
		Network:    false,
		Filesystem: false,
		Degraded:   []string{"platform: scanners do not run on this platform"},
	}
}

// Run always fails: a scan that needs a scanner fails closed here.
func (s *Sandbox) Run(context.Context, Spec) (Result, error) {
	return Result{}, ErrUnsupported
}

// HelperMain has nothing to do on this platform.
func HelperMain() {}
