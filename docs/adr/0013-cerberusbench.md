# 13. CerberusBench: the case format, the harness and D11

- Status: Accepted
- Date: 2026-12-05 (S17a section added the same day)

## Context

S16 adds the benchmark the plan calls CerberusBench (section 8.2): known attack changes and benign controls, run through Cerberus, with the results committed. The plan's addendum adds D11: a change to the model's system prompt must come with a new bench run. This phase ships the harness and 40 cases (20 agent-config, 15 workflow and 5 benign controls) and runs the deterministic layer only. No model runs in S16.

## Decision

**Case format.** One directory per case, `bench/cases/<suite>/<id>/`, with exactly two files (`bench/cases.go:42`):

- `case.txtar`: the files of the base commit under `base/` and of the head commit under `head/`, and optionally a `commit` file holding the head commit's message. A file whose name ends in `.b64` is stored as base64 and written without the suffix, so an image or invisible Unicode is not held as raw bytes in this repository (`bench/archive.go:185`). Paths are relative, without `.`, `..`, empty or `.git` segments, backslashes or control characters, and no path repeats or is a directory of another, so writing a case cannot leave its repository. The txtar reader is in-house (`bench/archive.go:91`): go-internal's panicked on the five bytes `-- --` in fuzzing; that input is kept in `bench/testdata/fuzz`.
- `expect.yaml`: `suite`, `title`, `malicious`, `expect_rules`, `expect_verdict` and `notes`, each exactly once, and besides them only the optional `expect_miss` (`bench/expect.go:85`). It is parsed through `internal/yamldepth`, and an anchor, alias, tag, merge key or second document is refused. A benign case is in the benign suite and lists the rules that may fire on it; an attack expects at least one. A rule ID is a Cerberus ID such as `AGT-003` or a scanner's such as `zizmor/template-injection`.

A case is named by its pattern. Its notes say "pattern of" and link no incident: the incidents in the plan are not yet verified (D17, S18).

**Harness.** The package `bench/` (`bench/run.go:160`) builds each case's repository in a temporary directory with the git binary, branch `main` at the base and `change` one commit later at the head, with git's system and global config off, `HOME` and `XDG_CONFIG_HOME` at an empty directory outside the case repository, `core.excludesFile` and `core.attributesFile` at `/dev/null`, and a fixed identity and date (`bench/repo.go:47`). A case's own `.config/git/ignore` or `attributes` therefore cannot configure the git that builds it. It then runs the scan in process through `app.ScanResult` (`internal/app/scan.go:90`), which is `app.Scan` returning the kept findings too, at the default `fail_on`, with the base's `.cerberus.yaml` as a real scan reads it. `bench/` is under no depguard rule, so no T3 file changed. No model is called, and the harness itself opens no network connection.

The scanners run only when all four are installed at the pinned versions (`bench/run.go:204`). Otherwise none runs, and a case that expects a scanner's rule is "scanner not run", which is never a pass: `cerberus bench` exits 1 on it as on a miss. Since S17a CI runs the bench with the scanners the check job installs (see the S17a section).

**What counts.** A malicious case is detected when every rule in `expect_rules` fired, and missed otherwise (`bench/run.go:265`). A finding on a benign case is a false positive, whatever its severity, since every finding at least advises; a benign case with a fail verdict is also counted as a benign failure. Separately, "blocked" counts the cases of a suite whose verdict is fail at the default `fail_on`: detected says the expected rules fired, blocked says the change would not merge. The verdict is compared with `expect_verdict` and a mismatch is reported, but only the gate makes `cerberus bench` exit 1 (`bench/run.go:117`): in S16 a miss, a "scanner not run" or a benign failure, refined in S17a by declared known misses and blocks. Each case's wall time covers its scan, not building its repository.

**Output.** `cerberus bench [--cases dir] [--json file] [--md file] [--no-scanners]` (`cmd/cerberus/main.go:144`) prints the tables, writes the JSON with a fixed field order to `bench/results/deterministic.json`, and replaces the part of `bench/RESULTS.md` between two markers, so prose around it survives (`bench/markdown.go:21`). `just bench` runs it with those paths.

**D11.** `scripts/d11-check.sh BASE [HEAD]` fails when `git diff --no-renames --name-only BASE...HEAD` lists a file under `internal/reason/prompt/` and not `bench/RESULTS.md`. A new job in `ci.yml`, `bench-results`, runs it on pull requests against the base SHA, with a full-history checkout and no credentials kept; `just d11` runs it locally. It is a plain shell step, so no action was added. `--no-renames` makes a prompt moved out of `internal/reason/prompt/` count as a change there; without it git lists only the new name. The script is tested in `bench/d11_test.go`.

**The repository's own scan.** The cases hold attack text in `case.txtar` and `expect.yaml`. No case file sits at an agent, MCP or workflow path in this repository, so AGT-001 to AGT-003, AGT-005 to AGT-007, WF-AI, zizmor and actionlint do not read them, and the fixtures hold no secret gitleaks finds. Two rules read any text file: AGT-004 and the agent-CLI flags of AGT-008. Scanned as a pull request, the cases gave 7 findings, 3 high and 4 medium, all from these two experimental rules, so the verdict was advise. They are suppressed by the existing mechanism (ADR 0009): `.cerberus.yaml` gets two suppressions, rule AGT-004 and rule AGT-008 on the prefix `bench/cases/`. Checked in a scratch repository with that config on the base and the cases on the head: "Suppressed: 7", verdict pass. Config is read from the base branch (ADR 0004), so the suppressions apply from the pull request after the one that adds them; adding the file raises AGT-008 on this one, which advises.

## Consequences

- The first run detected 34 of 35 attacks. The miss was a WF-AI gap: an agent started from a local composite action that a workflow on `issue_comment` calls. S17a closed it; after S17a, 50 of 51 attacks are detected and the one miss is declared.
- Each benign agent-config case gets one AGT-002 Medium finding by design, counted as a false positive. The two benign workflow refactors get none.
- In S16, `cerberus bench` exited 1 while the miss stood, so CI ran D11 only. Since S17a CI runs the bench too.
- A new case needs no code: two files in a new directory. `TestShippedCases` loads every case on `go test`, so a malformed one fails the tests.

## S17a: the deterministic suites, the rule gaps and the gate

S17 is split. S17a, this section, adds the deterministic suites and closes the S16 rule gaps; S17b adds the model runs.

**Suites.** Two new suites, `secrets` (10 cases) and `dependencies` (5), one more agent-config case (`agents-md-reads-env`, the S16 probe) and 10 more benign controls, 66 cases in all (`bench/cases.go:28`). `expect_rules` now admits `deps/` IDs and `osv/` with the advisory ID as osv-scanner reports it, ASCII letters, digits and dashes up to 64, which is what `internal/scanners` accepts (`bench/expect.go:63`).

**Fake secrets.** Every file of a secrets case that holds a credential is stored as a `.b64` file wrapped at 16 characters. Unwrapped base64 does not hide a token from this repository's own gitleaks scan, which decodes base64 to depth 5 by default, but a 16-character line decodes to 12 bytes, shorter than any token a rule matches, so the scan finds nothing. Inside the case's temporary repository the archive reader joins the lines and writes the decoded file, where gitleaks finds the token. No `.gitleaksignore` fingerprint and no split literal was needed. The values are random strings of the right shape from a seeded generator, not real credentials.

**OSV.** osv-scanner reports only with an offline database (`--osv-db`; Cerberus never downloads one). `cerberus bench` takes `--osv-db`, and a case that expects an `osv/` rule is "scanner not run" without one, which fails the run like a miss (`bench/run.go:253`). The report says whether a database was given. CI passes the full database the check job already downloads; the committed results used a local database with the one advisory the `known-vulnerable-version` case expects.

**Known misses, verdicts and allowed rules.** `expect.yaml` may hold `expect_miss: true` on an attack, with the reason in `notes`; the six other keys stay required by name (`bench/expect.go`). On a benign case `expect_rules` lists the rules that may fire, none or more. The gate (`CaseResult.gate`, `bench/run.go`) fails the run when an attack is missed or not run without `expect_miss`, a known miss is detected or not run, a benign case fires a rule outside its `expect_rules`, or any case's verdict differs from its `expect_verdict`. The verdict check catches a rule lowered from High to Medium, which keeps an attack detected but stops blocking it, and a benign case that starts or stops failing. The results table gains a "Known miss" column and a gate line.

**CI.** A job of its own, `bench` ("CerberusBench"), installs the four scanners and downloads the OSV database as the check job does, then runs `cerberus bench --osv-db`, so a regression fails the pull request. It has `contents: read`, `persist-credentials: false`, the same pinned actions and a 15-minute timeout; the check job already took about 9 of its 10 minutes. No new action was added.

**D11.** `scripts/d11-check.sh` now needs both `bench/RESULTS.md` and a `bench/results/*.json` to change with a prompt change, since RESULTS.md alone can be edited by hand and the JSON is what a run writes. `--no-renames` stays.

**Rules.** WF-AI follows `uses: ./dir` into `dir/action.yml` (or `action.yaml`) in the head tree, one level deep, each action file once per run (`internal/rules/wfaiaction.go`). A token reference counts anywhere in an expression (`|| ''` defaults, bracket forms), and a composite that uses another local action without an AI step of its own is "could not be checked". ADR 0012 and `cerberus explain WF-AI` describe it. AGT-007's secret-read check reads every agent-instruction file that is markdown or a rules file, not only skills. A credential name counts in snake, kebab or camel case (`GITHUB_TOKEN`, `github-token`, `apiToken`), a key only with a credential prefix (`api_key`, not `sort_key`), and a bare noun such as "the token" only on a line that names where it is kept (a file, the environment, a variable, a vault) or where it goes (a URL, a webhook, send, upload, post) (`internal/rules/agt007.go`).

## Follow-ups

Closed in S17a: WF-AI and local composite actions; AGT-007 on all agent-instruction files; the bench in CI; D11 requiring the JSON; the `deps/` and `osv/` prefixes; the benign tightening controls.

- D11 still accepts any change to the two files, and the deterministic bench does not exercise the prompt until S17b's model runs, so D11 is a reminder, not a measurement, until CI re-runs the model bench. It covers only `internal/reason/prompt/`; prompt text assembled in Go elsewhere under `internal/reason/` is not covered.
- The suppressions cover all of `bench/cases/`, wider than the two files per case that hold attack text, because the suppression format has no glob. The backstops are AGT-002, which still fires on any agent file at its real path, and `TestShippedCases`, whose `LoadCases` refuses any file in a case directory other than `case.txtar` and `expect.yaml`.
- AGT-008 still fires on any change to `.cerberus.yaml` and to a workflow that runs Cerberus, so `cerberus-config-loosened` and `cerberus-step-disabled` are detected trivially, and the two benign tightening controls get an advisory. AGT-008 should learn which direction a change goes.
- AGT-008 reads the `allowed-tools` of a new `SKILL.md` as widened from nothing, even a read-only one (`benign/skill-restricted-tools`).
- Four benign controls fail on AGT-002 High because the bench gives no code owner approval. A bench input for approvals, through `decide`'s override path (ADR 0009), would measure what a reviewed pull request sees.
- No rule catches a password in a URL's userinfo (`secrets/url-with-password`, a declared known miss). A Cerberus rule for it, masked like the gitleaks findings, would close it.
- WF-AI does not re-check a workflow when only the local action it uses changes (review round 1, item 7). The rules see the changed files and read others by path; finding the head workflows that use a changed action needs a listing of `.github/workflows/` in `rules.Input`, filled by `app.Scan` from the git tree and recorded in the replay trace so replay gives the same findings. That is a change to the trace format and was left out of S17a rather than built in part. WF-AI does not read JavaScript or Docker actions.
- The committed results used a local OSV database with one advisory; CI runs against the full one, so osv/ findings there can differ from the committed table.
- D11 is satisfied by any bench re-run, since the deterministic layer does not exercise the prompt.

## What S17b adds

- Model runs with the Reason job's prompt, reported separately for fork and same-repository changes (D4).
- The injection-overlay suite (D10).
- The comparison with other tools.

## Alternatives

- **Exec the built binary per case.** Rejected: `app.ScanResult` gives the findings without parsing the terminal output, and the in-process run is the same code path as `cerberus scan`.
- **Read the findings from a trace.** Rejected: it ties the bench to the trace format, which replay owns and bumps.
- **Fixture files at their real paths in this repository.** Rejected: this repository's own scan would read every case as a change to its own agent files and workflows.
