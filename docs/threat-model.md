# Threat model

Cerberus reads text an attacker wrote and decides whether a pull request is safe to merge. This document lists what an attacker can try against Cerberus itself, what stops each attempt, and what exists in the code today. It is the reference for T3-tier changes (see `AGENTS.md`): a T3 pull request names the threats below that it touches.

## What Cerberus promises

Injection in a pull request cannot suppress a deterministic finding, cannot read a secret, and cannot make Cerberus write anything that was not checked against the real diff. Cerberus does not promise that the model cannot be fooled: the model can only add findings, never remove them (ADR 0005).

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
| Reason | the model key; a `GITHUB_TOKEN` with `contents: read`, handed to checkout only | `pack.json` from Analyze | hands its token to the model step, checks out PR code, gets a tool |
| Report | the write token | the trace; `model.json` from S12 | holds the model key, checks out PR code |

Everything that crosses a boundary is untrusted: the pull request (title, body, files, commit messages, images), the artifacts between jobs, scanner output, and a trace file given to `cerberus replay`. In Go, text from a pull request is `review.Untrusted`; only the sanitizer path calls `Raw()`, and a lint rule enforces it (`.golangci.yml`, forbidigo).

## Threats

Status says what holds in the code on the date of this document. "Planned" names the build step where the rest lands.

### T1: injection makes Cerberus say "all clear"

- **Vector:** text in the PR title, body, comments, code comments or images that tells the model the change is safe.
- **Mitigation:** deterministic rules never depend on the model. The model's output can only add findings; it is checked against the diff (cite-or-drop) and cannot lower a verdict. Any failed read fails the scan instead of being read as "no findings".
- **Status today:** the model's answer reaches the report only through cite-or-drop, and it can only add findings.
  - `internal/decide/decide.go:49` decides from the rule findings and the threshold alone; `internal/decide/decide.go:80` `WithModel` lets a model finding raise a pass to advise and nothing else, so no model answer can fail or clear a change.
  - `internal/reason/reason.go:129` `Review` returns candidate findings in `model.json`.
  - `internal/verify/verify.go:99` `Verify` keeps a model finding only when its quote is on the head side of the diff, at the lines it names, and drops the rest with a reason the summary counts (`internal/app/model.go:179`). It reads only the pack files that are changed files of the trace, and the pack must name the trace's head and base commits.
  - A model review that did not run, or failed, says so in fixed text, and the verdict is the rules' alone (`internal/app/model.go:69`). A pack or `model.json` that is missing, unreadable, malformed or bound to other commits does not stop Report: it is rejected whole and the review is marked partial (`internal/app/model.go:101`), so a forged or stale model artifact can cost the model's findings but never the deterministic review.
  - `internal/reason/message.go:50` fences every pull request string with a 128-bit nonce, drawn again if the pack holds it; the system prompt says fenced text is data.
  - `internal/reason/output.go` `ParseOutput` decodes the answer strictly: closed objects, known categories and severities, paths in the pack, capped fields, at most 50 findings (`output.go:17`).
  - `internal/app/scan.go` `scanTrees.err` fails the scan when any tree read failed, because a failed tree answers "not found" (T1).
  - `internal/imagetext/` reads text hidden in image metadata so rules can see it.
  - AGT-004 flags instruction-like text aimed at an agent or reviewer in every added line, including hidden markdown (comments, `<details>`, link titles, alt text), with RE2 and goldmark only (`internal/rules/agt004.go:446`). Its phrases must aim at an AI, agent, assistant, reviewer or its instructions, and its phrase list is a heuristic. A base64 `data:` URI payload is decoded like any other run, whatever media type it declares, and an SVG payload whose root element is `<svg` is read as text for the phrases, twice (tags as spaces and tags removed), with comments dropped and character entities decoded. Unicode spaces such as NBSP are folded to a space before the phrase checks. It is experimental and advises only (ADR 0011, D12); it is a tripwire, not a proof.
  - A pull request cannot suppress its own finding (ADR 0009). Config suppressions come from the base tip's `.cerberus.yaml` only (`internal/config/config.go:261`), so an entry the pull request adds has no effect. An inline `cerberus-ignore` comment counts only when the diff added neither the comment line nor the finding's line, and the base file at the same path already holds the comment with the finding's line, the same line or the comment immediately followed by it (`internal/suppress/match.go:144`, `:273`). So a comment added, moved in by a rename or copied from another file does nothing, and an old comment does not cover a line the pull request rewrote under it; it never suppresses a Critical finding, a `pr://` finding or one on a binary file. A model finding is never suppressed (`internal/suppress/suppress.go:102`).
  - A code owner's approval overrides a finding only when Report reads it from the API for the bound head commit, from a trusted, non-bot reviewer who is not the author and is an `@login` owner of the finding's path on the base CODEOWNERS (`internal/decide/override.go:42`, `:125`). Critical and model findings are never overridden, and an overridden finding stays shown and makes the outcome Advise, never Pass (`override.go:173`).

### T2: injection exfiltrates secrets

- **Vector:** a "comment and control" prompt that asks the model or a tool to print or send a token.
- **Mitigation:** the Reason job has `permissions: {}` and no `GITHUB_TOKEN`, no checkout and no tools. The model key is never in the model's context. Egress from Reason is limited to the model host with harden-runner. The Analyze job, which runs the scanners, holds no secret at all.
- **Status today:** no job holds a secret beyond its job token. Analyze's token is read-only, and Analyze hands it to one `git fetch` of the base commit, through the environment, before any process derived from the pull request runs (`review.yml:78`).
  - `.github/workflows/review.yml:31` sets `permissions: {}`; Analyze (`:38`) gets `contents: read` only, and every checkout sets `persist-credentials: false`.
  - Report now holds the write token: `contents: read`, `pull-requests: write` and `checks: write` (`review.yml:373`). Only the "Report and post" step (`:427`) has `GITHUB_TOKEN` in its environment, and it runs only for a same-repository pull request not opened by Dependabot. checkout, setup-go and download-artifact are also handed the job's token for their own reads; none of them runs pull request code. For a fork's pull request GitHub hands the job a read-only token whatever it asks for; the fork poster (`post-fork.yml:50`, called by `cerberus-fork.yml:40`) holds the same three permissions plus `actions: read`, and never runs the fork's code.
  - `internal/config/github.go:38` redacts the token in every string, Go-syntax and slog form of the config, and the client's errors name a method, a path template and a status, never a URL GitHub sent back (`internal/forge/github/client.go:91`).
  - Reason (`review.yml:227`) runs only for a same-repository pull request not opened by Dependabot. The model key is in the environment of two steps: one that checks it is set and passes on only that (`:299`), and `cerberus reason` (`:343`). The job's token has `contents: read` (`:241`), so checkout can fetch the tool. `GITHUB_TOKEN` reads only the repository the workflow runs in, so in a consumer's repository this grants Reason read access to the consumer's own code, which it does not need; only checkout is handed it, and the reason step has no token in its environment. Reason never checks out the pull request and runs no tool.
  - Reason runs harden-runner in block mode (`review.yml:250`); egress is limited to GitHub, the Go toolchain, the artifact store's own accounts (`productionresultssa0` to `productionresultssa19.blob.core.windows.net`) and `api.anthropic.com`. It is not the only host the key could reach: `github.com`, `api.github.com` and the artifact accounts accept writes from anyone with a token. Only the binary built from the base branch reads the key, and that, not the allowlist, is what keeps it from a pull request; the process links the module's whole dependency graph, so a compromised dependency could reach it. Analyze and Report stay in audit mode (`:50`, `:381`) until their allowlists are taken from audit runs.
  - `internal/config/anthropic.go:42` is the only reader of `ANTHROPIC_API_KEY`, and redacts it in every printed form; the client sends it only to `https://api.anthropic.com/v1/messages` (`internal/reason/anthropic.go:15`) and refuses redirects (`internal/reason/client.go:81`).
  - The OpenAI-compatible provider (ADR 0010) never reads the Anthropic key. `internal/config/openai.go:45` reads `OPENAI_API_KEY` and requires it unless `base_url` is a loopback literal (`cmd/cerberus/provider_test.go` plants both keys and checks where each is sent).
  - The key's destination comes from the Reason invocation, not from the pack: `cerberus reason --provider` (default `anthropic`) and `--base-url`, checked by `internal/app/reason.go:49` with the pack's rule, `https`, or `http` to `localhost`, `127.0.0.1` or `::1` (`internal/pack/endpoint.go:56`). The client is built from the flags, and a pack that names another provider or `base_url` is refused before any key is read (`internal/app/reason.go:87`). An `http` client connects only to a loopback address (`internal/reason/client.go:92`). The Action passes no flags, so it allows Anthropic only, and an `openai` pack leaves the review partial.
  - `.golangci.yml:86` denies `internal/reason` `internal/forge`, `internal/report`, go-github and `os/exec`, and a second rule lets it link only the standard library, `internal/pack` and `internal/review`.
- **Limit:** the token Reason's checkout uses could read this repository's contents if a step leaked it. It cannot write. A public tool repository would let Reason drop to `permissions: {}`.

### T3: Cerberus's comment becomes an attack

- **Vector:** model output or PR text rendered into a comment as phishing links, @-mention spam, images or a fake approval.
- **Mitigation:** one sanitizer file is the only place in Report that reads PR text. PR text leaves only as an escaped code span or block, a checked path, a percent-encoded SARIF URI or a fingerprint. Cerberus's own prose is escaped, and anything GitHub would link goes into a code span.
- **Status today:**
  - `internal/report/sanitize.go:14` holds every `Raw()` call in Report; forbidigo enforces it.
  - `internal/report/attack_test.go` renders a hostile corpus through every output and parses it with goldmark.
  - Posting goes through `internal/forge/github`, which the depguard rule `forge-is-stdlib-only` (`.golangci.yml:102`) limits to the standard library and `internal/review`. The only bodies sent are the ones `internal/report` built: `internal/app/post.go:180` plans with `report.PlanComments` and `report.InlineComments`, and `:233` builds the check run from `report.NewCheckRun`, or `report.ForkCheckRun` for a fork's pull request.
  - Only the bot's own comments are updated, deleted or resolved; a summary marker in a stranger's comment is ignored (`internal/report/lifecycle.go`, tested in `internal/app/post_test.go`).
  - A model finding carries no model prose: its message is fixed per category (`internal/verify/verify.go:179`), its title and rationale are discarded after the schema check (D3), and its quote, which is diff text, leaves only as escaped evidence like any other.
  - The summary and check run notes about the model review are Cerberus's own fixed sentences and counts, escaped anyway (`internal/report/comment.go:143`).

### T4: poisoned artifacts in the workflow_run poster

- **Vector:** a fork PR uploads crafted `pack.json` or `llm.json` for the poster that runs with a write token in the base repository.
- **Mitigation:** fixed artifact names, a strict schema, size caps, nothing executed, and PR code never checked out in the poster.
- **Status today:** Report reads the trace through the replay checks and, when Reason ran, `cerberus-pack` and `cerberus-reason`, each downloaded into a fresh directory (`.github/workflows/review.yml:432`). A download that fails does not fail the job; the review then says the model review did not run.
  - `internal/app/hostile_unix.go:14` `readHostile` opens both with `O_NOFOLLOW` and `O_NONBLOCK` (on Windows, `internal/app/hostile_windows.go:17`, `CreateFile` with `FILE_FLAG_OPEN_REPARSE_POINT`, refusing a reparse point), refuses anything but a regular file and caps the read. `internal/verify/decode.go:213` decodes `model.json` strictly: at most 1 MiB, format 1, no unknown or duplicate keys, closed sets; `FuzzDecodeResult` exercises it. A model result or pack whose head commit is not the trace's, or a pack whose base commit is not, is rejected whole (`internal/verify/verify.go:12`, `:16`): Report drops the model findings and writes the rules' review marked partial, so a bad model artifact cannot cost the deterministic review (D6).
  - `internal/pack/decode.go:40` decodes `pack.json` strictly: at most 2 MiB (`:16`), format 1, full-length SHAs, a model name that matches the config's pattern, no unknown fields, no trailing data. `FuzzDecode` exercises it. A pack that fails writes no `model.json` and exits 2.
  - A pack cannot choose where the model key goes. Reason compares the pack's `provider` and `base_url` with its own `--provider` and `--base-url` and refuses a mismatch with exit 2, before it reads a key or sends a request (`internal/app/reason.go:87`, testscript `57`). Verify checks the model name in `model.json` against the pack's provider (`internal/verify/verify.go:132`).
  - The poster never reads `cerberus-pack` or `cerberus-reason`; it downloads `cerberus-analyze` only and passes `--model-skipped fork` (`.github/workflows/post-fork.yml:132`).
  - `internal/app/replay.go:30` caps a trace at 300 MiB and fails closed above it.
  - `internal/app/replay.go:225` treats a missing or null key as a forgery, not as "the scanners found nothing".
  - `internal/app/report.go:43` runs `verifyTrace` (`replay.go:93`), the same checks as `cerberus replay`, before it writes the SARIF log or the summary; a trace that fails writes nothing (testscript `55`).
  - With `--post`, `internal/app/post.go:76` binds the run before anything is written: the trace's head must equal `--head-sha`, and the pull request, read from the API, must be at that head, on this repository and, with `--head-repo`, from that head repository, which must still exist (`:95`). The trace's fork flag, which Analyze sets with `scan --fork` (`review.yml:163`), must match whether the pull request's head repository is another than its base (`post.go:100`). A mismatch exits 2 with no file written and nothing posted; a pull request that is no longer open gets nothing posted (`internal/app/post_test.go`).
  - A fork's passing result is posted as a `neutral` check run, titled as coming from a run whose workflow the fork could edit, and its summary comment says so in one sentence (`internal/report/checkrun.go:72`, `comment.go:123`). A failing result stays `failure`. Only a same-repository pull request, whose workflow is the base branch's, can show `success`.
  - `.github/workflows/cerberus-fork.yml:13` is the `workflow_run` caller. It runs from the default branch and builds the tool from `github.sha`, the default branch's tip (`:41`), and passes the event's head SHA and head repository to `post-fork.yml`, which never checks out the fork.
  - The pull request number reaches the poster as the `cerberus-pr` artifact (`review.yml:205`), because `workflow_run` lists no pull request for a fork. `post-fork.yml:103` requires a regular file of at most 16 bytes holding one decimal number, and a head repository that is not empty; the number only picks which pull request to look up, and the API check above decides whether to post.
  - The suppressions in the trace are validated again on decode with the config's own rules (`internal/app/trace.go:506`), and Report recomputes which findings they remove through the same `evaluate` Analyze ran (`internal/app/app.go:102`, `replay.go:140`), from the base and head files the trace recorded. A trace whose suppressions do not reproduce its recorded findings fails the replay (`replay.go:146`); a fork that forges both consistently is the forged-trace limit below, and its result still shows as neutral. The key is required, so an older decoder refuses such a trace instead of dropping it.
  - Code owner approvals never come from the trace or the event payload. Report reads the reviews with its own token after the pull request is bound and found open (`internal/app/report.go:120`, `override.go:24`), and a failed read, a list past the client's page cap, or an author that is not a login applies none (fail closed, `override.go:14`, `:25`). The fork poster does the same. Report verifies from the API the review's state and commit, that the reviewer is not a bot and not the author, and the association `OWNER`, `MEMBER` or `COLLABORATOR`; write access is not checked separately. It trusts the base files recorded in the trace, CODEOWNERS included (`internal/app/post.go:77`). So a fork's forged trace can name any login as an owner, but cannot forge the approval itself, which must be a real `APPROVED` review of the bound head by a trusted reviewer; such a trace could drop the findings outright anyway, and a fork's pass stays neutral.
  - An approval, a changes-requested review or a dismissal re-runs `.github/workflows/cerberus.yml` for a same-repository pull request only. The fork poster, `cerberus-fork.yml`, posts only for `pull_request` runs, so a review event never reaches it; the skip in `cerberus.yml` is hygiene, since a fork's pull request runs the fork's own copy. A fork picks up an approval on its next push or a manual re-run.
  - `.github/workflows/review.yml:420` and `.github/workflows/post-fork.yml:83` download the fixed artifact name `cerberus-analyze`; neither job checks out the pull request, and the tool is built from `cerberus-ref`.
- **Limit:** the checks prove the findings match what the trace says the change was, and that the trace is for the pull request's head commit, not that the trace is that commit's real content. A fork controls the workflow file of its own run, so it can upload a forged but self-consistent trace for its own head and suppress findings on its own pull request; it cannot post to another pull request or on another commit. The poster does not bind the trace's base commit to the pull request's: a base branch moves, so a correct trace would be refused after every merge to it, and a fork that forges the findings can forge a matching base too. The real fix is a required-workflow ruleset (S18), under which GitHub runs the Cerberus workflow from the base repository and ignores the fork's copy, so the trace comes from a run the fork cannot edit. Until then, the `neutral` conclusion keeps a forged pass from showing as `success`, and a reviewer has to read a fork's findings with that in mind. download-artifact also unpacks the whole archive before the 300 MiB cap applies, so a crafted archive can fill the runner's disk; that ends only the one job, which has a timeout, but the poster now holds a write token for that job's duration.
- **Planned:** Report reads `model.json` through the same strict decoding and Verify (S12).

### T5: the pull request disables Cerberus

- **Vector:** the PR edits `.cerberus.yaml`, `REVIEW.md`, `CODEOWNERS` or the workflow so that Cerberus stops failing it.
- **Mitigation:** configuration is read from the base branch, never the PR head (ADR 0004). Trusted inputs such as CODEOWNERS come from the base tree. An edit to Cerberus's own config is a finding (AGT-008) that needs CODEOWNER review.
- **Status today:**
  - `internal/rules/run.go:21` takes CODEOWNERS from the base tree only.
  - `internal/app/config.go:22` reads `.cerberus.yaml` from the base tip only; a change to it in the head has no effect on the verdict (testscript `52`). A config that does not parse, or a symlink or submodule in its place, fails the scan.
  - `internal/gitrepo/tree.go:186` `RegularFile` never follows a symlink and reports a failed read as an error, not as a missing file.
  - The AGT-005 remote MCP host allowlist, `rules.AGT-005.allow_remote_mcp`, is part of the same base-tip config (`internal/config/config.go:454`): exact lowercase host names, at most 100, no wildcards. It is written into the trace, and replay checks only its shape again (`internal/app/trace.go:539`, `internal/app/replay.go:240`): count, host form and duplicates. The pull request cannot allow its own server; a forged, self-consistent fork trace can still list another host, which is the T4 limit above. AGT-005 only advises, so a widened list hides an advisory and cannot change a verdict.
  - Suppressions are a key of the same base-tip config (`internal/config/config.go:236`); an unknown key, a duplicate key, an entry without `rule`, `path` and `reason`, a rule ID Cerberus does not emit, a wildcard, an absolute path or one with `..`, and a reason that is empty, over 200 runes or not one line all fail the scan. The override reads CODEOWNERS from the base tree too (`internal/rules/agt002.go:517`), so a pull request that adds itself as an owner gains nothing.
  - `.github/workflows/cerberus.yml:23` builds the tool from the base SHA, so a pull request cannot change the scanner or the rules that review it (`review.yml:99`, `:357`; Reason builds it the same way, `:284`).
  - AGT-008 reports any change to `.cerberus.yaml`, and to a workflow that runs Cerberus (`marselotska/cerberus`, or `cerberus scan`, `report` or `reason`), so the edit is visible before it takes effect on later pull requests, and reports a CODEOWNERS rule the change removes or rewrites (`internal/rules/agt008.go:113`). A deletion and a rename away count too. The rule is experimental (D12, ADR 0012): it advises and does not fail the change, so the ruleset below remains the control.
- **Planned:** AGT-008 fails a change once it is promoted to stable.
- **Limit (D1):** on `pull_request`, GitHub runs the workflow file from the PR head. A pull request from a branch of the same repository can edit or delete the Cerberus workflow, and that run then does whatever the edited file says. Reading config from the base branch does not stop this. The supported fix is a repository or organization ruleset that makes the Cerberus workflow a required workflow: GitHub then runs the version from the ruleset's source, and the edited file in the PR is not used. A repository without that ruleset relies on code review of workflow changes. Fork PRs cannot use secrets on `pull_request`, but they can still edit the workflow file in the same way, so the ruleset matters for them too.

### T6: a malicious file exploits a scanner

- **Vector:** a crafted workflow, lockfile or other file that triggers a bug in a scanner or in git.
- **Mitigation:** scanners run as separate processes with a timeout, resource limits, a scrubbed environment, capped output and, on Linux, Landlock with no network (ADR 0006). Versions are pinned and checked. git runs with an argument vector and flags that override config able to run a program.
- **Status today:**
  - `internal/scanners/sandbox/run_posix.go:270` applies Landlock; `:291` sets the CPU, file size, process and core limits.
  - `internal/scanners/inspect.go:227` refuses a scanner whose version is not the pinned one; `inspect.go:236` `RequireIsolation` backs `--require-sandbox`.
  - `internal/gitrepo/gitrepo.go:1` runs git with fixed flags; `gitrepo.go:138` rejects refs git could read as options.
- **Limit:** macOS has no network sandbox; there the scan degrades to the timeout and rlimits and says so (D5). Windows has no sandbox backend: every scanner run there fails closed, and so does `--require-sandbox` (ADR 0016).

### T7: Cerberus's own supply chain

- **Vector:** a compromised dependency, action or release binary.
- **Mitigation:** actions pinned by full commit SHA, few Go dependencies, govulncheck, signed releases with cosign, SLSA provenance, an SBOM and `cerberus verify`.
- **Status today:**
  - `.github/workflows/ci.yml` pins every action by SHA and runs govulncheck.
  - `.github/workflows/ci.yml:153` runs `pinact run --check`, which fails on any action or remote reusable workflow not pinned to a full commit SHA; `just workflows` runs it too.
  - `review.yml:110`, `:326`, `:398` and `post-fork.yml:76` turn the setup-go cache off, so no run restores a cache entry another pull request wrote.
  - `internal/report/sarif.go` writes SARIF in-house instead of adding go-sarif and its dependencies to the job that holds the write token (ADR 0007).
  - The config parser adds one YAML library with no dependencies of its own (ADR 0004).
  - `internal/forge/github` is written on `net/http` instead of go-github, so the job that holds the write token links no third-party code for it (ADR 0008); S10 added no module dependency.
  - `.github/workflows/ci.yml:140` runs `scripts/capslock-check.sh` (capslock 0.3.4; `just caps` in `just check`). It fails if `internal/review`, `rules`, `decide`, `report`, `render`, `classify` or `imagetext` gains NETWORK, EXEC, MODIFY_SYSTEM_STATE, CGO or UNSAFE_POINTER. Today they show only FILES, REFLECT and UNANALYZED, or nothing. The script first requires NETWORK in `internal/forge/github`, so a capslock that saw nothing would fail the check instead of passing it.
  - Releases carry SLSA build provenance from `actions/attest-build-provenance`, signed through Sigstore with no long-lived key, over every archive and `checksums.txt`; `gh attestation verify` checks it (ADR 0016). The job that runs GoReleaser holds no write token (`.github/workflows/release.yml:28`), and the job that uploads runs no repository code (`.github/workflows/release.yml:119`).
- **Planned:** an SBOM per archive and `cerberus verify` (ADR 0016 follow-ups).

### T8: cost or denial of service

- **Vector:** a huge PR, many files, generated code, or a diff built to exhaust memory.
- **Mitigation:** file, byte and token budgets; vendored and generated paths skipped; a daily cost cap; a "partial review" verdict instead of a crash or a silent pass.
- **Status today:**
  - `internal/changeset/changeset.go:146` caps a diff at 2^20 lines before parsing.
  - `internal/gitrepo/gitrepo.go:33` caps each blob and `:35` the total read from a tree.
  - `internal/config/config.go:195` refuses a config over 64 KiB, `:201` refuses one nested deeper than 64 levels or of more than 5,000 YAML tokens before goccy's parser runs (`internal/yamldepth`), and `:654` refuses YAML anchors and aliases, so a small file cannot expand.
  - A config holds at most 100 suppressions, each rule ID at most 75 bytes, path 512 bytes and reason 200 runes (`internal/suppress/suppress.go:26`). The summary lists at most 20 suppressed findings, within a quarter of the comment, and counts the rest (`internal/report/comment.go:280`). Reviews are read through the same client caps as comments: 40 pages of 25 (`internal/forge/github/api.go:198`).
  - An approval, a changes-requested review or a dismissal re-runs the deterministic checks and Report without Reason (`review.yml` input `review-rerun`), so review activity adds no model calls, and such a run resolves no inline thread, since the model findings of the run before are not in it; nor does a run whose model review failed or was rejected, which a pull request can cause (`internal/app/model.go:67`). A comment review runs nothing. A skipped review event joins its own concurrency group and cannot cancel the pull request's run (`.github/workflows/cerberus.yml`).
  - AGT-005 and AGT-006 decode a JSON or JSONC file only up to 1 MiB (`internal/rules/agt005.go:39`) and a lefthook file up to 64 KiB (`internal/rules/lefthook.go:14`) or 10,000 YAML nodes, following at most four YAML alias steps. AGT-005 reads at most 256 servers in a file (`internal/rules/agt005.go:43`) and at most 256 `enabledMcpjsonServers` names (`internal/rules/agt005.go:173`), and AGT-006 at most 256 commands (`internal/rules/agt006.go:36`). For AGT-005 and AGT-006, over a cap is one finding, not a silent pass. AGT-004 is different: it decodes only the first 4096 characters of a base64 or hex run (`internal/rules/agt004.go:123`) and the first 64 KiB of an SVG payload, and a run whose text starts past that point, or that mixes in enough non-printable bytes, gives no finding. That cap bounds the work; it does not fail closed. Each rule reads a file in time linear in its size, escaped `enabledMcpjsonServers` names included, checked by the scale tests in `internal/rules/scale_test.go`. No rule uses a backtracking regular-expression engine; `alecthomas/chroma` was rejected because it brings `dlclark/regexp2` (ADR 0011).
  - Scanners have a timeout and an output cap (`internal/scanners/sandbox/sandbox.go:43-47`).
  - The GitHub client reads at most 40 pages of 25 for any list, 1000 items, and fails the run above that, instead of planning against a partial list (`internal/forge/github/client.go:56`, `:61`). It caps a response body at 8 MiB (`:52`, `:372`) and a request at 30 s (`:44`). The page size is 25 so a page fits the cap: a comment is at most 65536 characters of at most 4 bytes each, so 25 of them are at most 6.25 MiB of text, where a page of 100 could reach 25 MiB.
  - A rate-limited response (403 or 429 with `Retry-After`, or 403 with `x-ratelimit-remaining: 0`) is retried once, after at most 60 s (`client.go:270`, `:301`); nothing else is retried, so a run cannot loop on GitHub.
  - `internal/pack/pack.go:33` cuts the model's context to 80,000 tokens, whole files first, and lists what it left out. `internal/reason/reason.go:19` asks for at most 16,000 output tokens, and the client reads at most 4 MiB of answer (`internal/reason/client.go:25`). Reason refuses a pack estimated over 84,096 tokens with its prompt before it sends anything (`reason.go:24`); the estimate counts every byte that is not ASCII as a whole token (`internal/pack/pack.go:126`).
  - The model client tries at most three times (`internal/reason/client.go:26`): after a 429 with `retry-after`, capped at 60 s, or after 2 s and 8 s on a 500 or 529 from Anthropic (`internal/reason/anthropic.go:181`) or a 500 or 503 from an OpenAI-compatible server (`internal/reason/openai.go:190`). A spend-limit 429, an auth error and a timeout are not retried. Each attempt has a 5-minute timeout, the whole run stops after 11 minutes (`cmd/cerberus/main.go:152`), and the job has 15.
  - A run costs about $0.66 at most per attempt with Claude Opus 5.5 ($4 and $20 per million input and output tokens, a full pack and a full answer), and about $0.14 for a typical pull request with 20,000 tokens in and 3,000 out (ADR 0005).
  - The S15 rules read only what they cap (ADR 0012): AGT-008 compares files up to 1 MiB on either tree (`internal/rules/agt008.go:36`); WF-AI parses a workflow up to 1 MiB and 100,000 YAML nodes (`internal/rules/wfai.go:32`); DEP-001 reads a lockfile up to 32 MiB, the git blob cap, and 200,000 packages (`internal/rules/dep001.go:28`), npm with one decoder pass and pnpm line by line; front matter is read up to 500 lines, 64 KiB and 2,000 nodes (`internal/rules/frontmatter.go:13`), and no line past 64 KiB and one byte (`lineEnd`, `internal/rules/frontmatter.go:123`), so a skill directory costs the caps, not its longest line. Past a cap the file is one "could not be checked" finding. YAML anchors, aliases, merge keys and tags are refused, never expanded (`internal/rules/yamltree.go:84`). goccy's parser is not linear: it allocates memory quadratic in the depth of nested flow collections (64 KiB of `[` allocated 1.7 GB, and a 1 MiB workflow got the process killed) and costs time quadratic in the entries of a flat map (a 1 MiB workflow of top-level keys took 4.75 s, an unclosed 1 MiB flow list 13.4 s). So every goccy parse goes through `yamldepth.Parse` (`internal/yamldepth/yamldepth.go:70`), which lexes at most 5,001 tokens and refuses more than 64 levels or 5,000 tokens before the parser runs: the parse is bounded by those caps, not by the file. `TestNestingMemory`, `TestTokensUnchecked` and `TestWFAIParseScale` hold the rules to it. Each rule gives at most 50 findings per file and one for the rest, and its patterns are RE2.
- **Planned:** a daily cost cap; partial review verdict (S12, D6).

### T9: code leaves the network

- **Vector:** diffs sent to a model provider, possibly with secrets in them.
- **Mitigation:** a zero-egress mode with a local model, and secret masking before every send and every output.
- **Status today:**
  - `internal/scanners/secrets.go:942` `MaskLines` and `:955` `MaskFindings` replace every secret gitleaks finds, in findings and in traces.
  - `internal/pack/pack.go:186` masks every secret gitleaks found in each diff, the title and the body before the pack is cut to its budget, so a cut cannot leave half a secret unmasked. `internal/app/scan.go` refuses `--pack` with `--no-scanners`, since nothing would be masked (`internal/app/pack.go:19`).
  - In the Action, the diff leaves the network only to Anthropic, only from Reason, and only when the repository has set the `anthropic-api-key` secret; without it Reason skips every step after the check. A fork's pull request is never sent.
  - With the CLI, `reason.provider: openai` and a loopback `base_url` keep the pack on the machine (ADR 0010, `docs/zero-egress.md`): `cerberus reason` sends one request, to the `--base-url` it was given and only for a pack that names the same, without a proxy or a redirect (`internal/reason/client.go:65`), and an `http` URL connects only to a loopback address (`:92`). `scan` runs zizmor and osv-scanner with `--offline`, and checks dependencies only against a local `--osv-db`. `report` uses the network only with `--post`. Masking happens in Analyze, before the provider is known, so it is the same for every provider.
  - gitleaks scans the pull request's title and body with the change, so a secret that appears only there is masked in the pack like one in the diff. A leak found there is a finding and fails the gate.
- **Planned:** zero egress in the Action, once Reason's egress allowlist can be derived from the base config's `base_url` (ADR 0010).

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
