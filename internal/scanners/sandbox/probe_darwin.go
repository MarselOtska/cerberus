package sandbox

// probe reports what macOS can enforce. It has no supported network sandbox:
// sandbox-exec is deprecated, so per D5 a scan degrades to timeout and rlimits
// and says so.
func probe() Isolation {
	return Isolation{
		Backend:    BackendRlimits,
		ABI:        0,
		Network:    false,
		Filesystem: false,
		Degraded: []string{
			"network: macOS has no supported sandbox, so a scanner can reach the network",
			"filesystem: a scanner can read what the current user can read",
			"memory: macOS does not enforce an address space limit",
		},
	}
}

// confine has nothing to apply: Isolation reports the gap.
func confine(confinePaths) error {
	return nil
}

// memoryLimit is empty: macOS accepts RLIMIT_AS without enforcing it, and
// Isolation reports the gap.
func memoryLimit(Limits) []rlimit {
	return nil
}
