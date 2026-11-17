// Command cerberus is the security gate for agent-era repositories.
package main

import (
	"fmt"
	"io"
	"os"
	"runtime/debug"
)

const (
	exitOK    = 0
	exitUsage = 2
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run holds everything main would do so tests can call it without a process.
func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 1 && args[0] == "version" {
		_, _ = fmt.Fprintln(stdout, "cerberus", buildVersion())

		return exitOK
	}

	_, _ = fmt.Fprintln(stderr, "usage: cerberus version")

	return exitUsage
}

// buildVersion reads the module version stamped by the Go toolchain, so no
// linker flag and no package-level variable is needed.
func buildVersion() string {
	info, ok := debug.ReadBuildInfo()
	if !ok || info.Main.Version == "" {
		return "(devel)"
	}

	return info.Main.Version
}
