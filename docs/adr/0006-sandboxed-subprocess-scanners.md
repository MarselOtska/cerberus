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

- a timeout, with SIGKILL to the process group of the scanner;
- rlimits for CPU, file size, process count and core dumps, set by a re-executed helper before the scanner starts, soft and hard alike so the scanner cannot raise them;
- an environment of four fixed variables, with nothing inherited;
- stdout capped, where passing the cap kills the scanner and fails the run, because truncated output could hide findings; stderr capped and never logged.

On Linux the helper also confines itself with Landlock through go-landlock before it starts the scanner, and the scanner inherits the rules. The ruleset is requested at ABI 11 in best-effort mode, so a kernel applies what it supports: read and execute on the system directories, the scanner's binary file and the input root that holds the files under review, and read and write without execute on a scratch directory. From ABI 4 TCP bind and connect are denied. From ABI 10 UDP bind, connect and send are denied too. Linux adds an address space limit, applied after the ruleset because under that limit the Go helper could no longer map memory.

The sandbox asks the kernel for its Landlock ABI and reports the answer.

The kill reaches only that process group. A child that calls `setsid` leaves the group and escapes it, and we build no second mechanism to chase it. `RLIMIT_CPU` and, on Linux, the Landlock policy are inherited and still bound such a process. If it keeps the scanner's output pipes open the run fails as a crash, so it cannot turn a dead scanner into a result.

A compromised scanner can read the system directories (`/usr`, `/lib`, `/lib64`, `/bin`, `/sbin`, `/etc`), its own binary and the input root of its run, and it can write only to its scratch directory. On a kernel below ABI 10 Landlock does not cover UDP, so UDP stays open and such a scanner could send what it can read in UDP datagrams. This is accepted because the Analyze job holds no secrets.

### Degradation is reported, never silent (D5)

macOS has no supported network sandbox (`sandbox-exec` is deprecated) and does not enforce `RLIMIT_AS`. There, and on a Linux kernel without Landlock, a scan degrades to the timeout and rlimits. A kernel below ABI 4 keeps the file system rules and loses the network rules. The degradation appears in the sandbox result, in `cerberus doctor`, and as a fixed note before the scan report. CI runs on Linux; degraded mode exists for a developer's own machine.

`cerberus scan --require-sandbox` makes isolation fail closed: degraded isolation is a fixed-text error and exit 2 before any scanner runs. The check runs on every scan with the flag, whether or not the change touches a workflow, so a runner that cannot isolate fails on its first run and not on the first workflow change. The S9 Action will pass this flag. Without the flag the note stays.

### No scanner gets a network (D5)

zizmor runs with `--offline`. actionlint needs no network. osv-scanner arrives in a later slice and must use a pinned offline database, so no scanner is an exception to the rule.

### Failure policy (D6)

A crash, timeout, output over the cap, unexpected exit code, malformed output, missing binary, binary inside the repository under review or scanner at another version than the pinned one is an error, and the scan exits 2 rather than passing. `--no-scanners` is the explicit way to skip them, and the report says they were skipped.

zizmor runs with `--strict-collection`. Without that flag it silently skips a file it cannot parse and reports the rest as clean, which fails open. When zizmor refuses a set of files, each file is audited alone. A file it refuses alone becomes a `zizmor/not-audited` finding: High under `.github/workflows/`, where GitHub would run it, and Medium elsewhere, because a file named `action.yml` in a fixture directory need not be an action. A refusal that no single file explains is a scanner failure.

Exit code 1 with no report also covers a file zizmor could not read, which is how a Landlock denial looks, so the exit code alone proves nothing. A refusal counts only when stderr holds the parse failure text of the pinned zizmor for that file; stderr is compared and never printed. Before the first refusal of a scan is accepted, a fixed canary workflow is audited through the same sandbox and flags, and a zizmor that does not report the canary's known finding fails the scan. The key of `zizmor/not-audited` is a hash of the file's content, so an unparseable file subtracts only when its bytes are identical on both sides, and a changed file that stays unparseable is reported.

### Scanner binaries are checked before they run

A scanner's path is resolved through symlinks and the real file is what runs, because Landlock grants exactly that file and nothing installed beside it. A binary inside the repository under review is refused, whether the path as written or the file it leads to lies there, because the change could have chosen either.

At scan time each scanner must report the version this build pins, zizmor 1.29.0 and actionlint 1.7.12, so a swapped binary cannot print a clean result. The error is fixed text and does not repeat what the binary printed. This catches a binary that reports another version. It does not catch one that lies about its version: there is no hash check. A version manager's shim that links to one dispatching binary, as mise does, resolves to that binary and fails the check, so the real scanner must be on `PATH`.

### Only what the change adds is reported

Each scanner runs on the merge base and the head of the change, the same two commits the diff compares, and a finding counts only if the head has more copies of it than the merge base. A finding is keyed by tool, rule ID, head path and the trimmed text of the flagged line, so a finding that only moved is not reported and editing the flagged line reports it again. A rename maps the base path to the head path only when the directory is unchanged, compared byte for byte: GitHub runs only `.github/workflows`, spelled exactly so, so a file moved there from a fixture directory or from `.GitHub/workflows/` is a new workflow, and an action moved to another directory is a new action.

`zizmor/dangerous-triggers` is keyed by rule ID, head path and the name of the trigger instead of a line, because the source does not identify the trigger: an alias such as `on: *t` keeps its line when the anchor changes, and an edit inside `on:` changes the text around a trigger that stayed. The name comes from zizmor's annotation, matched against a fixed list of `pull_request_target` and `workflow_run`, so no scanner text is kept. A finding whose annotation is not on the list is never subtracted, and two dangerous triggers in one file are two keys.

The cost is that an unchanged line keeps its old key even when a change elsewhere makes it more dangerous. A new `pull_request_target` trigger is still reported as `zizmor/dangerous-triggers`, but the old step it endangers is not reported again, and widening the filters of a dangerous trigger the base already has is not reported either. We accept this so that old findings do not block every pull request that touches the file.

One known limit: a changed workflow that calls an unchanged local action, such as `uses: ./testdata/fix`, does not bring that action into the scan, so the action's findings are not reported.

### Scanner output is untrusted

Output is parsed strictly. Paths and evidence become `review.Untrusted` and reach the terminal only through `internal/render`. A rule ID is rebuilt from a checked character set, and the message of a finding is fixed Cerberus text. Errors never quote scanner output.

### Dependencies

| Dependency | Version | License | Use |
|---|---|---|---|
| `github.com/landlock-lsm/go-landlock` | v0.11.2 | MIT | Landlock rulesets on Linux |
| `golang.org/x/sys` | v0.50.0 | BSD-3-Clause | rlimit constants the standard library does not define on every platform |
| `golang.org/x/sync` | v0.25.0 | BSD-3-Clause | `errgroup`: runs the scanners in parallel and stops on the first failure |
| `kernel.org/pub/linux/libs/security/libcap/psx` | v1.2.78 | BSD-3-Clause or GPL-2.0-only, used under BSD-3-Clause | Indirect, through go-landlock: applies the ruleset to every thread |
| `go.uber.org/goleak` | v1.3.0 | MIT | Tests only: no goroutine outlives a sandbox run |
| zizmor | tested with 1.29.0 | MIT | External binary |
| actionlint | tested with 1.7.12 | MIT | External binary |

## Consequences

- Linux gets isolation with no extra package and no user namespace, and CI fails if its runner cannot provide it. macOS gets a smaller guarantee, and says so each time.
- Landlock restricts the helper and the scanner but not the kernel's view of them: unlike a namespace, it hides no process and no network interface. UDP stays open below ABI 10.
- A change that touches a workflow needs zizmor and actionlint installed at the pinned versions, or `--no-scanners`. A missing or mismatched scanner blocks instead of passing unnoticed, and upgrading a scanner means changing the pin in the same change.
- A scanner child that calls `setsid` can outlive the timeout kill, bounded by the inherited rlimits and Landlock policy.
- `RLIMIT_NPROC` counts every process of the user and, on Linux, threads too, so its limit is a generous fork-bomb backstop rather than a budget.
- The binary must call `sandbox.HelperMain` first in `main`, as must `TestMain` in any package that runs a sandbox.
- The trace format gains the scanner results, because replay runs no scanner and must print what the scan printed.

## Alternatives

- **Bubblewrap.** Rejected. GitHub's runners do not ship it, and Ubuntu 24.04 restricts unprivileged user namespaces through AppArmor, so the isolation would be missing exactly where the gate runs. It covers UDP on every kernel, which Landlock does only from ABI 10; that gap is accepted above.
- **`sandbox-exec` on macOS.** Rejected: deprecated by Apple, and a profile would suggest a guarantee we cannot stand behind.
- **Containers.** Rejected: a daemon dependency and far heavier than one short process per scanner.
- **Skip scanners when isolation is missing.** Rejected: losing the findings on a developer's machine is worse than running with reported, reduced isolation.
