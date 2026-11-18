package sandbox

import "context"

// probe reports what macOS can enforce. It has no supported network sandbox:
// sandbox-exec is deprecated, so per D5 a scan degrades to timeout and rlimits
// and says so.
func probe(context.Context) (string, Isolation) {
	return "", Isolation{
		Backend:    BackendRlimits,
		Network:    false,
		Filesystem: false,
		Degraded: []string{
			"network: macOS has no supported sandbox, so a scanner can reach the network",
			"filesystem: a scanner can read what the current user can read",
			"memory: macOS does not enforce an address space limit",
		},
	}
}

// memoryLimit is empty: macOS accepts RLIMIT_AS without enforcing it, and
// Isolation reports the gap.
func memoryLimit(Limits) []rlimit {
	return nil
}
