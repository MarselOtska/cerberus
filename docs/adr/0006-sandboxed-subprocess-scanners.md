# 6. Scanners run as sandboxed subprocesses

- Status: Accepted
- Date: 2026-11-18

## Context

Cerberus wraps existing scanners instead of reimplementing them (ADR 2). Those scanners parse files an attacker wrote in a pull request, so a parser bug in one of them is a bug on the machine that runs Cerberus, and that machine can hold tokens. A scanner's output is attacker-influenced too: findings quote workflow text, and that text reaches a terminal (T10).

Three questions need one answer: whether a scanner runs inside our process or beside it, what confines it, and what happens when it fails. The build plan also left a contradiction to settle (D5): the sandbox promises no network, and some scanners normally use one.

## Decision

### Subprocess, not in-process

zizmor and actionlint run as separate binaries through `internal/scanners/sandbox`.

zizmor is written in Rust, so a subprocess is the only option. The addendum (section 12.9) suggested linking actionlint as a Go library. We deviate from that: actionlint runs through the sandbox as well. In-process, a crash or runaway parse in actionlint would take the scan with it and could not be limited or killed, and its large dependency tree would join our build. One path for every scanner also means one set of limits to test.

### Sandbox model

Every run gets, on every platform:

- a timeout, with SIGKILL to the whole process group;
- rlimits for CPU, file size, process count and core dumps, set by a re-executed helper before the scanner starts, soft and hard alike so the scanner cannot raise them;
- an environment of four fixed variables, with nothing inherited;
- stdout capped, where passing the cap kills the scanner and fails the run, because truncated output could hide findings; stderr capped and never logged.

On Linux the scanner also runs inside bubblewrap: new network, PID, IPC, UTS and user namespaces, all capabilities dropped, and a filesystem view of the system directories, the scanner binary and a read-only copy of the files under review. Linux adds an address space limit.

Bubblewrap is probed with a real run, since being installed does not prove it works: Ubuntu 24.04's AppArmor policy can refuse unprivileged user namespaces.

### Degradation is reported, never silent (D5)

macOS has no supported network sandbox (`sandbox-exec` is deprecated) and does not enforce `RLIMIT_AS`. There, and on a Linux machine where bubblewrap is missing or refused, a scan degrades to the timeout and rlimits. The degradation appears in the sandbox result, in `cerberus doctor`, and as a fixed note before the scan report. CI runs on Linux; degraded mode exists for a developer's own machine.

### No scanner gets a network (D5)

zizmor runs with `--offline`. actionlint needs no network. osv-scanner arrives in a later slice and must use a pinned offline database, so no scanner is an exception to the rule.

### Failure policy (D6)

A crash, timeout, output over the cap, unexpected exit code, malformed output or missing binary is an error, and the scan exits 2 rather than passing. `--no-scanners` is the explicit way to skip them.

zizmor runs with `--strict-collection`. Without that flag it silently skips a file it cannot parse and reports the rest as clean, which fails open. The consequence is that a workflow zizmor cannot parse stops the scan.

### Scanner output is untrusted

Output is parsed strictly. Paths and evidence become `review.Untrusted` and reach the terminal only through `internal/render`. A rule ID is rebuilt from a checked character set, and the message of a finding is fixed Cerberus text. Errors never quote scanner output.

### Dependencies

| Dependency | Version | License | Use |
|---|---|---|---|
| `golang.org/x/sys` | v0.50.0 | BSD-3-Clause | rlimit constants the standard library does not define on every platform |
| `go.uber.org/goleak` | v1.3.0 | MIT | Tests only: no goroutine outlives a sandbox run |
| bubblewrap (`bwrap`) | v0.13.1 is current; the host's package is used | LGPL-2.0-or-later | External binary on Linux. Not linked, not vendored, not shipped |
| zizmor | tested with 1.29.0 | MIT | External binary |
| actionlint | tested with 1.7.12 | MIT | External binary |

## Consequences

- Linux gets real isolation. macOS gets a smaller guarantee, and says so each time.
- A change that touches a workflow needs zizmor and actionlint installed, or `--no-scanners`. A missing scanner blocks instead of passing unnoticed.
- `RLIMIT_NPROC` counts every process of the user and, on Linux, threads too, so its limit is a generous fork-bomb backstop rather than a budget.
- The binary must call `sandbox.HelperMain` first in `main`, as must `TestMain` in any package that runs a sandbox.
- The trace format gains the scanner results, because replay runs no scanner and must print what the scan printed.

## Alternatives

- **Landlock through go-landlock (v0.11.2, MIT).** Rejected. Landlock's network rules cover TCP only, so UDP and DNS stay open, which breaks the no-network promise. Confining only the child would also need the same re-exec bubblewrap already gives us, and older kernels lack the feature.
- **`sandbox-exec` on macOS.** Rejected: deprecated by Apple, and a profile would suggest a guarantee we cannot stand behind.
- **Containers.** Rejected: a daemon dependency and far heavier than one short process per scanner.
- **Skip scanners when isolation is missing.** Rejected: losing the findings on a developer's machine is worse than running with reported, reduced isolation.
