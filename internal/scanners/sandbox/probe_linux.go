package sandbox

import (
	"fmt"
	"strconv"

	"github.com/landlock-lsm/go-landlock/landlock"
	llsyscall "github.com/landlock-lsm/go-landlock/landlock/syscall"
	"golang.org/x/sys/unix"
)

// networkABI is the first Landlock ABI that can deny TCP.
const networkABI = 4

// The rights a scanner gets beyond the read and execute of landlock.RODirs.
// Scratch has no execute right: a scanner has no reason to run what it wrote.
const (
	scratchRights landlock.AccessFSSet = llsyscall.AccessFSReadFile | llsyscall.AccessFSWriteFile |
		llsyscall.AccessFSReadDir | llsyscall.AccessFSRemoveDir | llsyscall.AccessFSRemoveFile |
		llsyscall.AccessFSMakeDir | llsyscall.AccessFSMakeReg | llsyscall.AccessFSTruncate
	devNullRights    landlock.AccessFSSet = llsyscall.AccessFSReadFile | llsyscall.AccessFSWriteFile | llsyscall.AccessFSTruncate
	devURandomRights landlock.AccessFSSet = llsyscall.AccessFSReadFile
	// listRights hold no read of a file: listing every directory still reads
	// nothing outside the rules above.
	listRights landlock.AccessFSSet = llsyscall.AccessFSReadDir
)

// abiVersion asks the kernel through landlock_create_ruleset. Any error means
// Landlock is absent or switched off at boot.
func abiVersion() int {
	abi, err := llsyscall.LandlockGetABIVersion()
	if err != nil {
		return 0
	}

	return abi
}

// probe reports what this kernel's Landlock enforces.
func probe() Isolation {
	abi := abiVersion()

	switch {
	case abi >= networkABI:
		return Isolation{Backend: BackendLandlock, ABI: abi, Network: true, Filesystem: true, Degraded: nil}
	case abi > 0:
		return Isolation{
			Backend:    BackendLandlock,
			ABI:        abi,
			Network:    false,
			Filesystem: true,
			Degraded: []string{
				"network: Landlock ABI " + strconv.Itoa(abi) + " has no network rules, so a scanner can reach the network",
			},
		}
	default:
		const reason = "this kernel has no Landlock"

		return Isolation{
			Backend:    BackendRlimits,
			ABI:        0,
			Network:    false,
			Filesystem: false,
			Degraded: []string{
				"network: " + reason + ", so a scanner can reach the network",
				"filesystem: " + reason + ", so a scanner can read what the current user can read",
			},
		}
	}
}

// confine restricts this process and whatever it executes. The ruleset holds no
// network rule, so every TCP bind and connect is denied from ABI 4 on. Best
// effort only lowers the ruleset to what the kernel knows, which probe reports;
// an error from a kernel that has Landlock stops the scan. ListDirs adds
// READ_DIR on /, which lists every directory but reads no file.
func confine(p confinePaths) error {
	if abiVersion() == 0 {
		return nil
	}

	rules := []landlock.Rule{
		landlock.RODirs("/usr", "/lib", "/lib64", "/bin", "/sbin", "/etc").IgnoreIfMissing(),
		landlock.ROFiles(p.binary),
		landlock.RODirs(p.input),
		landlock.PathAccess(scratchRights, p.scratch),
		landlock.PathAccess(devNullRights, "/dev/null").IgnoreIfMissing(),
		landlock.PathAccess(devURandomRights, "/dev/urandom").IgnoreIfMissing(),
	}

	// A read-only directory that is missing is an error: a scanner that cannot
	// read its database must fail, not run without it.
	if len(p.readOnly) > 0 {
		rules = append(rules, landlock.RODirs(p.readOnly...))
	}

	// Landlock rules cover the whole tree under a path, so letting a scanner open
	// / means letting it list every directory.
	if p.listDirs {
		rules = append(rules, landlock.PathAccess(listRights, "/"))
	}

	err := landlock.V11.BestEffort().Restrict(rules...)
	if err != nil {
		return fmt.Errorf("sandbox: landlock: %w", err)
	}

	return nil
}

func memoryLimit(l Limits) []rlimit {
	return []rlimit{{resource: unix.RLIMIT_AS, value: l.MemoryBytes}}
}
