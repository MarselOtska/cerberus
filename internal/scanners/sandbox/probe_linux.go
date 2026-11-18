package sandbox

import (
	"context"
	"os/exec"
	"time"

	"golang.org/x/sys/unix"
)

// probeTimeout bounds the one bubblewrap run that shows it works here.
const probeTimeout = 10 * time.Second

// probe runs bubblewrap once. Being installed is not enough: Ubuntu 24.04's
// AppArmor policy can refuse the unprivileged user namespace it needs.
func probe(ctx context.Context) (string, Isolation) {
	path, err := exec.LookPath("bwrap")
	if err != nil {
		return "", degraded("bubblewrap is not installed")
	}

	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()

	args := append(bwrapArgs("/bin/sh", "/usr"), "/bin/sh", "-c", ":")

	//nolint:gosec // G204: the binary comes from PATH like git does; the arguments are constants.
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = []string{}

	if err := cmd.Run(); err != nil {
		return "", degraded("bubblewrap cannot create a sandbox on this machine")
	}

	return path, Isolation{Backend: BackendBubblewrap, Network: true, Filesystem: true, Degraded: nil}
}

func degraded(reason string) Isolation {
	return Isolation{
		Backend:    BackendRlimits,
		Network:    false,
		Filesystem: false,
		Degraded: []string{
			"network: " + reason + ", so a scanner can reach the network",
			"filesystem: " + reason + ", so a scanner can read what the current user can read",
		},
	}
}

func memoryLimit(l Limits) []rlimit {
	return []rlimit{{resource: unix.RLIMIT_AS, value: l.MemoryBytes}}
}
