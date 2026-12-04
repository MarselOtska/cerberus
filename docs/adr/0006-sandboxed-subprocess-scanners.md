# 6. Scanners run as sandboxed subprocesses

- Status: Accepted
- Date: 2026-11-18

## Context

Cerberus wraps existing scanners instead of reimplementing them (ADR 2). Those scanners parse files an attacker wrote in a pull request, so a parser bug in one of them is a bug on the machine that runs Cerberus, and that machine can hold tokens. A scanner's output is attacker-influenced too: findings quote workflow text, and that text reaches a terminal (T10).

Three questions need one answer: whether a scanner runs inside our process or beside it, what confines it, and what happens when it fails. The build plan also left a contradiction to settle (D5): the sandbox promises no network, and some scanners normally use one.

## Decision

### Subprocess, not in-process

zizmor and actionlint run as separate binaries through `internal/scanners/sandbox`.

zizmor is written in Rust, so a subprocess is the only option. The [plan addendum](../plan/aegis-plan-addendum.md) (section 12.9) suggested linking actionlint as a Go library. We deviate from that: actionlint runs through the sandbox as well. In-process, a crash or runaway parse in actionlint would take the scan with it and could not be limited or killed, and its large dependency tree would join our build. One path for every scanner also means one set of limits to test.

### Sandbox model

Every run gets, on every platform:

- a timeout, with SIGKILL to the process group of the scanner;
- rlimits for CPU, file size, process count and core dumps, set by a re-executed helper before the scanner starts, soft and hard alike so the scanner cannot raise them;
- an environment of four fixed variables, with nothing inherited;
- stdout capped, where passing the cap kills the scanner and fails the run, because truncated output could hide findings; stderr capped and never logged.

On Linux the helper also confines itself with Landlock through go-landlock before it starts the scanner, and the scanner inherits the rules. The ruleset is requested at ABI 11 in best-effort mode, so a kernel applies what it supports: read and execute on the system directories, the scanner's binary file, the input root that holds the files under review and, for osv-scanner, the OSV database directory, and read and write without execute on a scratch directory. osv-scanner alone also gets READ_DIR on `/`: version 2.7.1 opens `/` as an `os.Root` and walks down to each lockfile, so without it no lockfile is read. Landlock rules cover the whole tree under a path, so no narrower rule lets it do that. From ABI 4 TCP bind and connect are denied. From ABI 10 UDP bind, connect and send are denied too. Linux adds an address space limit, applied after the ruleset because under that limit the Go helper could no longer map memory.

The sandbox asks the kernel for its Landlock ABI and reports the answer.

The kill reaches only that process group. A child that calls `setsid` leaves the group and escapes it, and we build no second mechanism to chase it. `RLIMIT_CPU` and, on Linux, the Landlock policy are inherited and still bound such a process. If it keeps the scanner's output pipes open the run fails as a crash, so it cannot turn a dead scanner into a result.

A compromised scanner can read the system directories (`/usr`, `/lib`, `/lib64`, `/bin`, `/sbin`, `/etc`), its own binary, the input root of its run and any extra read-only directory its run names (only the OSV database today), and it can write only to its scratch directory. osv-scanner can also list the names of every directory and file on the machine, though it can read none of those files. Landlock never governed `stat`, so any scanner could already test whether a path it guessed exists; this turns guessing into listing. On a developer machine those names include the home directory and project names. On a kernel below ABI 10 Landlock does not cover UDP, so UDP stays open and such a scanner could send what it can read in UDP datagrams. This is accepted because the Analyze job holds no secrets. A compromised osv-scanner could also place file names in the package names and versions of its report, which Cerberus checks only for size and encoding, and the Report job would post them on the pull request. On a CI runner those names are the runner image and checkout paths, which are public; this is accepted for now, and checking each reported package against the lockfile Cerberus wrote is a planned hardening.

### Degradation is reported, never silent (D5)

macOS has no supported network sandbox (`sandbox-exec` is deprecated) and does not enforce `RLIMIT_AS`. There, and on a Linux kernel without Landlock, a scan degrades to the timeout and rlimits. A kernel below ABI 4 keeps the file system rules and loses the network rules. The degradation appears in the sandbox result, in `cerberus doctor`, and as a fixed note before the scan report. CI runs on Linux; degraded mode exists for a developer's own machine.

`cerberus scan --require-sandbox` makes isolation fail closed: degraded isolation is a fixed-text error and exit 2 before any scanner runs. The check runs on every scan with the flag, whether or not the change touches a workflow, so a runner that cannot isolate fails on its first run and not on the first workflow change. The S9 Action will pass this flag. Without the flag the note stays.

### No scanner gets a network (D5)

zizmor runs with `--offline`. actionlint and gitleaks need no network. osv-scanner runs with `--offline` and `--local-db-path`, reading a database directory given with `--osv-db`; no scanner is an exception to the rule.

Cerberus never downloads the OSV database. Whoever runs it does: CI fetches `all.zip` for npm, PyPI, Go and crates.io into a directory before the tests, and the S9 Action will do the same. The directory is passed to the sandbox as one extra read-only path, and the scanner's environment stays the four fixed variables. A database inside the repository under review is refused, because the change could have written it. With no database configured, or a directory that does not exist, osv-scanner is skipped and the report carries a fixed note, the same pattern as `--no-scanners`; `cerberus doctor` reports the database and warns when it is older than seven days.

### Failure policy (D6)

A crash, timeout, output over the cap, unexpected exit code, malformed output, missing binary, binary inside the repository under review or scanner at another version than the pinned one is an error, and the scan exits 2 rather than passing. `--no-scanners` is the explicit way to skip them, and the report says they were skipped.

zizmor runs with `--strict-collection`. Without that flag it silently skips a file it cannot parse and reports the rest as clean, which fails open. When zizmor refuses a set of files, each file is audited alone. A file it refuses alone becomes a `zizmor/not-audited` finding: High under `.github/workflows/`, where GitHub would run it, and Medium elsewhere, because a file named `action.yml` in a fixture directory need not be an action. A refusal that no single file explains is a scanner failure.

Exit code 1 with no report also covers a file zizmor could not read, which is how a Landlock denial looks, so the exit code alone proves nothing. A refusal counts only when stderr holds the parse failure text of the pinned zizmor for that file; stderr is compared and never printed. Before the first refusal of a scan is accepted, a fixed canary workflow is audited through the same sandbox and flags, and a zizmor that does not report the canary's known finding fails the scan. The key of `zizmor/not-audited` is a hash of the file's content, so an unparseable file subtracts only when its bytes are identical on both sides, and a changed file that stays unparseable is reported.

### Scanner binaries are checked before they run

A scanner's path is resolved through symlinks and the real file is what runs, because Landlock grants exactly that file and nothing installed beside it. A binary inside the repository under review is refused, whether the path as written or the file it leads to lies there, because the change could have chosen either.

At scan time each scanner must report the version this build pins, zizmor 1.29.0, actionlint 1.7.12, gitleaks 8.30.1 and osv-scanner 2.7.1, so a swapped binary cannot print a clean result. The error is fixed text and does not repeat what the binary printed. This catches a binary that reports another version. It does not catch one that lies about its version: there is no hash check. A version manager's shim that links to one dispatching binary, as mise does, resolves to that binary and fails the check, so the real scanner must be on `PATH`.

### Only what the change adds is reported

Each scanner runs on the merge base and the head of the change, the same two commits the diff compares, and a finding counts only if the head has more copies of it than the merge base. A finding is keyed by tool, rule ID, head path and the trimmed text of the flagged line, so a finding that only moved is not reported and editing the flagged line reports it again. A rename maps the base path to the head path only when the directory is unchanged, compared byte for byte: GitHub runs only `.github/workflows`, spelled exactly so, so a file moved there from a fixture directory or from `.GitHub/workflows/` is a new workflow, and an action moved to another directory is a new action.

`zizmor/dangerous-triggers` is keyed by rule ID, head path and the name of the trigger instead of a line, because the source does not identify the trigger: an alias such as `on: *t` keeps its line when the anchor changes, and an edit inside `on:` changes the text around a trigger that stayed. The name comes from zizmor's annotation, matched against a fixed list of `pull_request_target` and `workflow_run`, so no scanner text is kept. A finding whose annotation is not on the list is never subtracted, and two dangerous triggers in one file are two keys.

The cost is that an unchanged line keeps its old key even when a change elsewhere makes it more dangerous. A new `pull_request_target` trigger is still reported as `zizmor/dangerous-triggers`, but the old step it endangers is not reported again, and widening the filters of a dangerous trigger the base already has is not reported either. We accept this so that old findings do not block every pull request that touches the file.

One known limit: a changed workflow that calls an unchanged local action, such as `uses: ./testdata/fix`, does not bring that action into the scan, so the action's findings are not reported.

### Secrets and dependencies

gitleaks scans every file the change adds or modifies and every commit message, with Cerberus's own config and ignore file. The config is an embedded copy of the gitleaks 8.30.1 default rules without their global path allowlist, so a secret under `node_modules/`, `vendor/`, in a lock file or in an `.svg` is reported. A test pins the embedded copy by its checksum; no test compares it with the upstream file. The comment beside it records the upstream URL, the upstream file's sha256 and the lines removed (21 to 70), so a reviewer can redo the comparison by hand. A `.gitleaks.toml`, `.gitleaksignore` or `gitleaks:allow` comment in the change is not honoured (`--ignore-gitleaks-allow`). Encoded text is decoded to gitleaks' default depth of 5, and both the encoded and the decoded form are masked. A file gitleaks cannot read is a High `gitleaks/not-scanned` finding, and its content is withheld: the trace holds a placeholder instead, and no finding about it shows evidence. That is a file over the size cap, an archive by name, a binary as gitleaks decides it (with `github.com/h2non/filetype` at the version gitleaks uses), or a compressed stream filetype does not know: zlib (a valid header that also inflates, looked for only when the first bytes are not printable UTF-8 text, since ordinary sentences such as "(Screenshots below)" pass the header check), an lz4 frame, framed snappy, Unix compress, a zip local file header anywhere past the first byte, a gzip stream at any offset (the magic number and method `1F 8B 08`, reserved flag bits zero, and data that inflates to at least 8 bytes, at most 1024 candidates and 1 MiB of compressed input across all of them before the file counts as unread, since each candidate reads on to the end of the file and nested headers over empty stored blocks would otherwise cost 1024 times the file size), and a gzip stream in base64 (`H4sI` at the start of a base64 run and at least 20 more base64 characters; `H4sI` in the middle of a run, as in a lockfile's sha512 integrity hashes, is chance). gitleaks reads any binary filetype does not know as text, so a compressed stream behind binary bytes can hide a secret that the same bytes uncompressed would not; only a binary filetype recognises is opaque to gitleaks, and that one is withheld anyway. A zlib stream past the first byte, such as the one in every PNG, is not looked for. A base file gitleaks cannot read is withheld and reported the same way. Each withheld path has exactly one such finding, and replay refuses a trace whose withheld list differs from those findings' paths or names a path the trace does not hold. A High fixes the verdict, so replay compares the verdict always, withheld paths or not. A secret is old when the merge base holds it under the same rule in the file the head file came from: the same path, or the old path of a rename from any directory, since a secret that moved with its file is not a new leak. The line number plays no part. A secret in a commit message has no base and is always new. Each secret found is masked as `[REDACTED]` in every finding's path and evidence, the rules' included, and in every trace file, so neither the terminal nor a trace keeps it. Findings are masked once, by scan, after the verdict: a second pass masked the placeholders again and nested them. Single-line secrets are masked as whole values. Within a multi-line secret, such as a private key, every line strictly between the BEGIN and END markers is masked whole, trimmed, whatever it holds, and so is text beside a marker unless it is only quoting. The markers stay visible. A piece under 8 bytes is never masked: a mask replaces its text everywhere, and key lines of `a` or `+` turned every such character in the trace into a placeholder, so `diff.patch` no longer parsed, replay failed and an unrelated finding lost its path and evidence. A file or commit message that holds a multi-line secret with such a piece is withheld instead, with a High `gitleaks/not-scanned` finding, like a file gitleaks cannot read. Only a last piece of at most 4 base64 characters, the tail a real key may have, is neither masked nor withheld. Real keys have 64-character lines, so only a crafted or oddly formatted key is withheld. Masking by position, by path and line, would mask such a key without withholding it, but needs a map from gitleaks' lines onto the diff hunks, the reads and the commit messages; it is left for later. An earlier rule masked only runs of 16 or more base64 characters, and any such threshold leaves a gap: a key written as quoted strings of 12 characters each stayed in the trace in full. So prose a pull request wraps in a fake key block is masked too and is no longer shown. That costs no detection: the rules run on the raw text before masking, and a new key block is a High finding, so the verdict is the same.

Accepted residuals. Masking scans every trace file and every finding for every secret, so its CPU cost grows with the number of secrets times the size of the output. The cap on the spans one Mask call keeps (2^20) bounds its memory, not that time. The embedded config keeps the rule-level allowlists of `generic-api-key`, so a candidate on an `import {...} from` line or after `--mount=type=secret,` is not reported; removing them would make the config differ from the upstream file in more than the global allowlist. Each line of a multi-line secret masks that text everywhere in the trace and in every finding, so a fake key block on the base side, which fails nothing, can redact unrelated text; too much masking fails safe, so we accept it. The same holds on the head side: a line of 8 or more bytes inside a fake key block in one file masks that text in every other file, so a pull request can hide the evidence of, say, its AGENTS.md injection line by also adding it inside a fake key block; the key's High finding stays. A zlib stream after the first line of a text file, and a zlib stream in base64 (starting `eJ`), are not detected: gitleaks reads the first as text and decodes the second to deflate data, not text, so a secret inside either is missed. A crafted deflate stream whose bytes are all printable is missed as well. A mask of 8 or more bytes that matches a diff header line, such as a fake key whose inner lines are `--- /dev/null`, also masks that header in the stored diff.patch, which then does not parse, so replay exits 2. That fails closed: the key's High finding stays and nothing leaks. Positional masking, which masks only the spans where a secret was found, is the fix and is deferred.

osv-scanner reads the lockfiles the change adds or modifies, with Cerberus's own config, so an `osv-scanner.toml` in the change is ignored. A finding is an (ecosystem, package, version, advisory) the head has more of than the merge base, reported as `osv/<id>` on the lockfile: High for a `MAL-` advisory, a malicious package, and Medium otherwise. No `--osv-db` skips the check with a note; one that is set but missing, or lacks an ecosystem a changed lockfile needs, stops the scan (exit 2), and so does one that holds the repository or the temporary directory. A changed manifest without a changed lockfile next to or above it, and a dependency file of an ecosystem Cerberus does not check, is a Low `deps/no-lockfile` or `deps/unsupported` finding on that file.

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
| `github.com/h2non/filetype` | v1.1.3 | MIT | Binary and archive detection for gitleaks' input, the version gitleaks 8.30.1 uses (its `go.mod`); a test pins it and depguard allows it only in `internal/scanners` |
| zizmor | tested with 1.29.0 | MIT | External binary |
| actionlint | tested with 1.7.12 | MIT | External binary |
| gitleaks | tested with 8.30.1 | MIT | External binary |
| osv-scanner | tested with 2.7.1 | Apache-2.0 | External binary |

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
