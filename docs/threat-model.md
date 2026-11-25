# Threat model

Cerberus reads text an attacker wrote and decides whether a pull request is safe to merge. This document lists what an attacker can try against Cerberus itself, what stops each attempt, and what exists in the code today. It is the reference for T3-tier changes (see `AGENTS.md`): a T3 pull request names the threats below that it touches.

## What Cerberus promises

Injection in a pull request cannot suppress a deterministic finding, cannot read a secret, and cannot make Cerberus write anything that was not checked against the real diff. Cerberus does not promise that the model cannot be fooled: the model can only add findings, never remove them (ADR 0005, planned for S11).

## Assets

- The model API key, held by the Reason job only.
- The GitHub write token, held by the Report job only.
- The verdict: a pass that should have been a fail is the main way Cerberus can be defeated.
- The reviewer's trust in what Cerberus posts on a pull request.
- The code under review, for repositories that must not send it outside their network.

## Trust boundaries

Cerberus runs as three jobs with split privileges (ADR 0003):

| Job | Holds | Reads | Never |
|---|---|---|---|
| Analyze | `contents: read` | the base and head trees, the diff | holds a secret, runs PR code or scripts |
| Reason | the model key | `pack.json` from Analyze | holds a `GITHUB_TOKEN`, checks out code, gets a tool |
| Report | the write token | `pack.json`, `llm.json` | holds the model key, checks out PR code |

Everything that crosses a boundary is untrusted: the pull request (title, body, files, commit messages, images), the artifacts between jobs, scanner output, and a trace file given to `cerberus replay`. In Go, text from a pull request is `review.Untrusted`; only the sanitizer path calls `Raw()`, and a lint rule enforces it (`.golangci.yml`, forbidigo).

## Threats

Status says what holds in the code on the date of this document. "Planned" names the build step where the rest lands.

### T1: injection makes Cerberus say "all clear"

- **Vector:** text in the PR title, body, comments, code comments or images that tells the model the change is safe.
- **Mitigation:** deterministic rules never depend on the model. The model's output can only add findings; it is checked against the diff (cite-or-drop) and cannot lower a verdict. Any failed read fails the scan instead of being read as "no findings".
- **Status today:** rules and scanners only, no model call yet.
  - `internal/decide/decide.go:49` decides from findings and the threshold alone.
  - `internal/app/scan.go` `scanTrees.err` fails the scan when any tree read failed, because a failed tree answers "not found" (T1).
  - `internal/imagetext/` reads text hidden in image metadata so rules can see it.
- **Planned:** ADR 0005 and the model call in S11; `internal/verify` cite-or-drop in S12.

### T2: injection exfiltrates secrets

- **Vector:** a "comment and control" prompt that asks the model or a tool to print or send a token.
- **Mitigation:** the Reason job has `permissions: {}` and no `GITHUB_TOKEN`, no checkout and no tools. The model key is never in the model's context. Egress from Reason is limited to the model host with harden-runner. The Analyze job, which runs the scanners, holds no secret at all.
- **Status today:** no job holds a secret beyond its read-only job token. Analyze hands that token to one `git fetch` of the base commit, through the environment, before any process derived from the pull request runs (`review.yml:68`).
  - `.github/workflows/review.yml:24` sets `permissions: {}`; Analyze (`:32`) and Report (`:169`) each get `contents: read` only, and every checkout sets `persist-credentials: false`.
  - harden-runner runs in audit mode in both jobs (`review.yml:40`, `:174`) to record the real egress first.
  - Reason is not built; `review.yml:156` marks where it goes.
- **Planned:** Reason with the model key and harden-runner in block mode (S11); `internal/reason` (S11).

### T3: Cerberus's comment becomes an attack

- **Vector:** model output or PR text rendered into a comment as phishing links, @-mention spam, images or a fake approval.
- **Mitigation:** one sanitizer file is the only place in Report that reads PR text. PR text leaves only as an escaped code span or block, a checked path, a percent-encoded SARIF URI or a fingerprint. Cerberus's own prose is escaped, and anything GitHub would link goes into a code span.
- **Status today:**
  - `internal/report/sanitize.go:14` holds every `Raw()` call in Report; forbidigo enforces it.
  - `internal/report/attack_test.go` renders a hostile corpus through every output and parses it with goldmark.
  - Nothing is posted yet; Report builds bodies only.
- **Planned:** model text always in a code span (S12, D3); posting through `internal/forge` (S10).

### T4: poisoned artifacts in the workflow_run poster

- **Vector:** a fork PR uploads crafted `pack.json` or `llm.json` for the poster that runs with a write token in the base repository.
- **Mitigation:** fixed artifact names, a strict schema, size caps, nothing executed, and PR code never checked out in the poster.
- **Status today:** the one artifact Cerberus passes between jobs is the trace, and Report reads it only through the replay checks.
  - `internal/app/replay.go:30` caps a trace at 300 MiB and fails closed above it.
  - `internal/app/replay.go:229` treats a missing or null key as a forgery, not as "the scanners found nothing".
  - `internal/app/report.go:39` runs `verifyTrace` (`replay.go:82`), the same checks as `cerberus replay`, before it writes the SARIF log or the summary; a trace that fails writes nothing (testscript `55`).
  - `.github/workflows/review.yml:197` and `.github/workflows/post-fork.yml:66` download the fixed artifact name `cerberus-analyze`; neither job checks out the pull request, and the tool is built from `cerberus-ref`.
- **Limit:** the checks prove the findings match what the trace says the change was, not that the trace is the pull request's real content. A fork controls the workflow file of its own run, so it can upload a forged but self-consistent trace. Binding the trace's head SHA to the `workflow_run` head SHA comes with posting (S10). download-artifact also unpacks the whole archive before the 300 MiB cap applies, so a crafted archive can fill the runner's disk; that ends only the one job, which has a timeout and no write token yet.
- **Planned:** the `workflow_run` caller for `post-fork.yml` and the head SHA binding (S10); `pack.json` and `llm.json` (S11).

### T5: the pull request disables Cerberus

- **Vector:** the PR edits `.cerberus.yaml`, `REVIEW.md`, `CODEOWNERS` or the workflow so that Cerberus stops failing it.
- **Mitigation:** configuration is read from the base branch, never the PR head (ADR 0004). Trusted inputs such as CODEOWNERS come from the base tree. An edit to Cerberus's own config is a finding (AGT-008) that needs CODEOWNER review.
- **Status today:**
  - `internal/rules/run.go:18` takes CODEOWNERS from the base tree only.
  - `internal/app/config.go:22` reads `.cerberus.yaml` from the base tip only; a change to it in the head has no effect on the verdict (testscript `52`). A config that does not parse, or a symlink or submodule in its place, fails the scan.
  - `internal/gitrepo/tree.go:186` `RegularFile` never follows a symlink and reports a failed read as an error, not as a missing file.
  - `.github/workflows/cerberus.yml:23` builds the tool from the base SHA, so a pull request cannot change the scanner or the rules that review it (`review.yml:89`, `:182`).
- **Planned:** AGT-008 flags PR edits to `.cerberus.yaml` and the workflow (S15).
- **Limit (D1):** on `pull_request`, GitHub runs the workflow file from the PR head. A pull request from a branch of the same repository can edit or delete the Cerberus workflow, and that run then does whatever the edited file says. Reading config from the base branch does not stop this. The supported fix is a repository or organization ruleset that makes the Cerberus workflow a required workflow: GitHub then runs the version from the ruleset's source, and the edited file in the PR is not used. A repository without that ruleset relies on code review of workflow changes. Fork PRs cannot use secrets on `pull_request`, but they can still edit the workflow file in the same way, so the ruleset matters for them too.

### T6: a malicious file exploits a scanner

- **Vector:** a crafted workflow, lockfile or other file that triggers a bug in a scanner or in git.
- **Mitigation:** scanners run as separate processes with a timeout, resource limits, a scrubbed environment, capped output and, on Linux, Landlock with no network (ADR 0006). Versions are pinned and checked. git runs with an argument vector and flags that override config able to run a program.
- **Status today:**
  - `internal/scanners/sandbox/run_posix.go:270` applies Landlock; `:291` sets the CPU, file size, process and core limits.
  - `internal/scanners/inspect.go:227` refuses a scanner whose version is not the pinned one; `inspect.go:236` `RequireIsolation` backs `--require-sandbox`.
  - `internal/gitrepo/gitrepo.go:1` runs git with fixed flags; `gitrepo.go:138` rejects refs git could read as options.
- **Limit:** macOS has no network sandbox; there the scan degrades to the timeout and rlimits and says so (D5).

### T7: Cerberus's own supply chain

- **Vector:** a compromised dependency, action or release binary.
- **Mitigation:** actions pinned by full commit SHA, few Go dependencies, govulncheck, signed releases with cosign, SLSA provenance, an SBOM and `cerberus verify`.
- **Status today:**
  - `.github/workflows/ci.yml` pins every action by SHA and runs govulncheck.
  - `.github/workflows/ci.yml:141` runs `pinact run --check`, which fails on any action or remote reusable workflow not pinned to a full commit SHA; `just workflows` runs it too.
  - `review.yml:100`, `:191` and `post-fork.yml:60` turn the setup-go cache off, so no run restores a cache entry another pull request wrote.
  - `internal/report/sarif.go` writes SARIF in-house instead of adding go-sarif and its dependencies to the job that holds the write token (ADR 0007).
  - The config parser adds one YAML library with no dependencies of its own (ADR 0004).
- **Planned:** signing, provenance, SBOM and `cerberus verify` (S19).

### T8: cost or denial of service

- **Vector:** a huge PR, many files, generated code, or a diff built to exhaust memory.
- **Mitigation:** file, byte and token budgets; vendored and generated paths skipped; a daily cost cap; a "partial review" verdict instead of a crash or a silent pass.
- **Status today:**
  - `internal/changeset/changeset.go:146` caps a diff at 2^20 lines before parsing.
  - `internal/gitrepo/gitrepo.go:33` caps each blob and `:35` the total read from a tree.
  - `internal/config/config.go:103` refuses a config over 64 KiB, and `:227` refuses YAML anchors and aliases, so a small file cannot expand.
  - Scanners have a timeout and an output cap (`internal/scanners/sandbox/sandbox.go:43-47`).
- **Planned:** token budget and the cost cap (S11); partial review verdict (S12, D6).

### T9: code leaves the network

- **Vector:** diffs sent to a model provider, possibly with secrets in them.
- **Mitigation:** a zero-egress mode with a local model, and secret masking before every send and every output.
- **Status today:**
  - `internal/scanners/secrets.go:942` `MaskLines` and `:955` `MaskFindings` replace every secret gitleaks finds, in findings and in traces.
  - No code is sent anywhere yet.
- **Planned:** masking in the context pack (S11); zero-egress docs (S13).

### T10: deceptive Unicode in Cerberus's own report

- **Vector:** a quoted snippet holding invisible or bidi characters that make the report say something other than what the file says.
- **Mitigation:** every quoted string is shown with invisible and control characters escaped, such as `\u{E0041}`.
- **Status today:**
  - `internal/render/render.go:131` `Escape` is used by the terminal output and by every Report output.
  - `internal/report/attack_test.go` checks that every rune in every output is visible.

## Out of scope

- An attacker who can already push to the base branch or change repository settings.
- A compromised GitHub runner or GitHub itself.
- Bugs in the code under review that are not about agent configuration, workflows, secrets or dependencies.

`SECURITY.md` says how to report a way around any mitigation above.
