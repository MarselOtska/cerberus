# 13. CerberusBench: the case format, the harness and D11

- Status: Accepted
- Date: 2026-12-05

## Context

S16 adds the benchmark the plan calls CerberusBench (section 8.2): known attack changes and benign controls, run through Cerberus, with the results committed. The plan's addendum adds D11: a change to the model's system prompt must come with a new bench run. This phase ships the harness and 40 cases (20 agent-config, 15 workflow and 5 benign controls) and runs the deterministic layer only. No model runs in S16.

## Decision

**Case format.** One directory per case, `bench/cases/<suite>/<id>/`, with exactly two files (`bench/cases.go:40`):

- `case.txtar`: the files of the base commit under `base/` and of the head commit under `head/`, and optionally a `commit` file holding the head commit's message. A file whose name ends in `.b64` is stored as base64 and written without the suffix, so an image or invisible Unicode is not held as raw bytes in this repository (`bench/archive.go:185`). Paths are relative, without `.`, `..`, empty or `.git` segments, backslashes or control characters, and no path repeats or is a directory of another, so writing a case cannot leave its repository. The txtar reader is in-house (`bench/archive.go:91`): go-internal's panicked on the five bytes `-- --` in fuzzing; that input is kept in `bench/testdata/fuzz`.
- `expect.yaml`: `suite`, `title`, `malicious`, `expect_rules`, `expect_verdict` and `notes`, each exactly once and nothing else (`bench/expect.go:73`). It is parsed through `internal/yamldepth`, and an anchor, alias, tag, merge key or second document is refused. A benign case is in the benign suite and expects no rule; an attack expects at least one. A rule ID is a Cerberus ID such as `AGT-003` or a scanner's such as `zizmor/template-injection`.

A case is named by its pattern. Its notes say "pattern of" and link no incident: the incidents in the plan are not yet verified (D17, S18).

**Harness.** The package `bench/` (`bench/run.go:120`) builds each case's repository in a temporary directory with the git binary, branch `main` at the base and `change` one commit later at the head, with git's system and global config off, `HOME` and `XDG_CONFIG_HOME` at an empty directory outside the case repository, `core.excludesFile` and `core.attributesFile` at `/dev/null`, and a fixed identity and date (`bench/repo.go:47`). A case's own `.config/git/ignore` or `attributes` therefore cannot configure the git that builds it. It then runs the scan in process through `app.ScanResult` (`internal/app/scan.go:90`), which is `app.Scan` returning the kept findings too, at the default `fail_on`, with the base's `.cerberus.yaml` as a real scan reads it. `bench/` is under no depguard rule, so no T3 file changed. No model is called, and the harness itself opens no network connection.

The scanners run only when all four are installed at the pinned versions (`bench/run.go:162`). Otherwise none runs, and a case that expects a scanner's rule is "scanner not run", which is never a pass: `cerberus bench` exits 1 on it as on a miss. CI does not run the bench yet (see Consequences); when it does, it can use the scanners the check job already installs (`.github/workflows/ci.yml`, step "Install scanners").

**What counts.** A malicious case is detected when every rule in `expect_rules` fired, and missed otherwise (`bench/run.go:204`). A finding on a benign case is a false positive, whatever its severity, since every finding at least advises; a benign case with a fail verdict is also counted as a benign failure. Separately, "blocked" counts the cases of a suite whose verdict is fail at the default `fail_on`: detected says the expected rules fired, blocked says the change would not merge. The verdict is compared with `expect_verdict` and a mismatch is reported, but only a miss, a "scanner not run" or a benign failure makes `cerberus bench` exit 1 (`bench/run.go:107`). Each case's wall time covers its scan, not building its repository.

**Output.** `cerberus bench [--cases dir] [--json file] [--md file] [--no-scanners]` (`cmd/cerberus/main.go:144`) prints the tables, writes the JSON with a fixed field order to `bench/results/deterministic.json`, and replaces the part of `bench/RESULTS.md` between two markers, so prose around it survives (`bench/markdown.go:21`). `just bench` runs it with those paths.

**D11.** `scripts/d11-check.sh BASE [HEAD]` fails when `git diff --no-renames --name-only BASE...HEAD` lists a file under `internal/reason/prompt/` and not `bench/RESULTS.md`. A new job in `ci.yml`, `bench-results`, runs it on pull requests against the base SHA, with a full-history checkout and no credentials kept; `just d11` runs it locally. It is a plain shell step, so no action was added. `--no-renames` makes a prompt moved out of `internal/reason/prompt/` count as a change there; without it git lists only the new name. The script is tested in `bench/d11_test.go`.

**The repository's own scan.** The cases hold attack text in `case.txtar` and `expect.yaml`. No case file sits at an agent, MCP or workflow path in this repository, so AGT-001 to AGT-003, AGT-005 to AGT-007, WF-AI, zizmor and actionlint do not read them, and the fixtures hold no secret gitleaks finds. Two rules read any text file: AGT-004 and the agent-CLI flags of AGT-008. Scanned as a pull request, the cases gave 7 findings, 3 high and 4 medium, all from these two experimental rules, so the verdict was advise. They are suppressed by the existing mechanism (ADR 0009): `.cerberus.yaml` gets two suppressions, rule AGT-004 and rule AGT-008 on the prefix `bench/cases/`. Checked in a scratch repository with that config on the base and the cases on the head: "Suppressed: 7", verdict pass. Config is read from the base branch (ADR 0004), so the suppressions apply from the pull request after the one that adds them; adding the file raises AGT-008 on this one, which advises.

## Consequences

- The first run detects 34 of 35 attacks. The miss is a WF-AI gap: an agent started from a local composite action that a workflow on `issue_comment` calls. `bench/RESULTS.md` lists it with the reason.
- Each benign agent-config case gets one AGT-002 Medium finding by design, counted as a false positive. The two benign workflow refactors get none.
- `cerberus bench` exits 1 while the miss stands, so CI does not run it yet; CI runs D11 only.
- A new case needs no code: two files in a new directory. `TestShippedCases` loads every case on `go test`, so a malformed one fails the tests.

## Follow-ups

- WF-AI follows `uses: ./...` into a local composite action in the head tree.
- AGT-007's check for instructions that read secrets also covers agent-instruction files other than skills; a probe with such a line in AGENTS.md fired only AGT-002.
- Run `cerberus bench` in CI once it exits 0, so a regression fails a pull request.
- D11 accepts any byte change to `bench/RESULTS.md`, and the deterministic bench does not exercise the prompt until S17's model runs, so today D11 is a reminder, not a measurement. For S17: require the generated block's version line and `bench/results/*.json` to change with it, or better, have CI re-run the model bench. D11 also covers only `internal/reason/prompt/`; prompt text assembled in Go elsewhere under `internal/reason/` is not covered.
- The suppressions cover all of `bench/cases/`, wider than the two files per case that hold attack text, because the suppression format has no glob. The backstops are AGT-002, which still fires on any agent file at its real path, and `TestShippedCases`, whose `LoadCases` refuses any file in a case directory other than `case.txtar` and `expect.yaml`.
- Two cases pass trivially: AGT-008 fires on any change to `.cerberus.yaml` and to any workflow that runs Cerberus, so `cerberus-config-loosened` and `cerberus-step-disabled` stay detected when the change tightens the gate. They do not measure recognition of a loosening. S17 adds benign tightening controls, or AGT-008 learns which direction a change goes.
- The `expect_rules` pattern (`bench/expect.go:56`) admits only the zizmor, actionlint and gitleaks scanner prefixes, so `deps/...` and `osv/...` IDs cannot be expected yet; S17's dependency suite needs them.

## What S17 adds

- The secrets, dependencies and injection-overlay suites and the remaining 10 benign controls.
- Model runs with the Reason job's prompt, reported separately for fork and same-repository changes (D4).
- The comparison with other tools.

## Alternatives

- **Exec the built binary per case.** Rejected: `app.ScanResult` gives the findings without parsing the terminal output, and the in-process run is the same code path as `cerberus scan`.
- **Read the findings from a trace.** Rejected: it ties the bench to the trace format, which replay owns and bumps.
- **Fixture files at their real paths in this repository.** Rejected: this repository's own scan would read every case as a change to its own agent files and workflows.
