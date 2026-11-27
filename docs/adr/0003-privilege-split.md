# 3. Three jobs with split privileges

- Status: Accepted
- Date: 2026-11-25

## Context

Published prompt-injection attacks on AI review actions share one shape: a single process read text the attacker wrote and also held a secret or a token that could write. Injected text then only had to persuade the model to use what the process already held. Cerberus reads attacker text by design, on every pull request, so it cannot rely on the model resisting injection.

Cerberus needs three privileges in total: read access to the repository, a model API key, and a GitHub token that can post comments, check runs and code scanning results. No single step needs more than one of them.

## Decision

A review runs as three GitHub Actions jobs. Each holds one privilege at most, and they talk only through artifacts.

| Job | Permissions | Secrets | Does |
|---|---|---|---|
| Analyze | `contents: read` | none | reads the base and head trees, runs the deterministic rules and the sandboxed scanners, builds `pack.json` |
| Reason | `permissions: {}` | the model key | sends the pack to the model with no tools and a JSON schema for the answer, writes `llm.json` |
| Report | `pull-requests`, `checks`, `security-events` write | none besides the token | verifies every model finding against the diff, decides, sanitizes, posts |

The rules that keep the split:

- Analyze never runs code or scripts from the pull request.
- Reason gets no checkout and no `GITHUB_TOKEN`. The key is passed to the HTTP client, never into the prompt. Egress is limited to the model host with harden-runner.
- Report never imports `internal/reason` or a model SDK; depguard enforces an allowlist for `internal/report`. It never checks out PR code.
- Both artifacts are untrusted input to the job that reads them: fixed names, a strict schema, size caps, never executed.
- Fork PRs: GitHub gives no secrets to `pull_request` runs from forks, so Reason is skipped and the review has deterministic findings only. The posting job then runs from `workflow_run` in the base repository and reads artifacts only (`post-fork.yml`).

The same split carries over to a later server mode as three worker roles: an analyzer without secrets, a reasoner whose egress goes only to the model host, and a reporter with a short-lived installation token.

## Consequences

- Injected text can change only JSON fields in `llm.json`, and Report checks each of them against the real diff before anything is posted (threats T1, T2 and T3 in `docs/threat-model.md`).
- A compromised scanner in Analyze finds no secret to steal (T6).
- A review costs three job start-ups and two artifact round trips instead of one job.
- Fork PRs get no model review. The report says so, so a pass on a fork PR is not mistaken for a full review (D4).
- The split holds only if the workflow that runs is the one we wrote. A same-repository PR can edit the workflow; ADR 0004 covers that limit.
- The CLI runs all three steps in one process on a developer's machine. The split is a property of the Action and of server mode, not of local runs.

## Alternatives

- **One job with all three privileges.** The common shape of AI review actions, and the shape those attacks used. Rejected.
- **Two jobs, Reason and Report merged.** Saves one artifact hop, but puts the model key and the write token in one process, so an injected answer could use the token directly. Rejected.
- **Relying on the model to refuse injected instructions.** Not a control: how well a model resists injection varies by model and input and cannot be proven. Rejected as a mitigation; it is measured in the bench instead.

## As built in S9b

- `.github/workflows/review.yml` is reusable through `workflow_call` and has two of the three jobs. Analyze (`contents: read`) checks out the pull request and the tool side by side, scans with `--require-sandbox` and uploads the trace as `cerberus-analyze`, kept for one day. Report (`contents: read`) checks out only the tool, downloads that artifact and runs `cerberus report`, which verifies the trace as `cerberus replay` does before it writes the SARIF log or the job summary.
- Reason is not built. A comment at `review.yml:180` marks its place for S11, with `permissions: {}`, the model key as its only secret and harden-runner in block mode.
- Report has no write token until S10 posts comments and the check run. Its exit code is the gate for now.
- The tool is built from the `cerberus-ref` input, which the dogfood caller `.github/workflows/cerberus.yml` sets to the pull request's base SHA. The workflow file itself still comes from the head (ADR 0004, D1).
- `.github/workflows/post-fork.yml` is the fork poster's report job, reading another run's artifact with `actions: read`. Nothing calls it from `workflow_run` yet, and the check that the trace belongs to the pull request's head SHA comes with posting in S10.
- harden-runner runs in audit mode in every job, so the block-mode allowlist in S11 is built from recorded egress.

## As built in S10

- Report holds the write token: `contents: read`, `pull-requests: write` and `checks: write` (`review.yml:196`). `security-events: write` is not granted, because the SARIF log stays an artifact. Only the "Report and post" step (`review.yml:250`) has `GITHUB_TOKEN` in its environment, and it runs only for a same-repository pull request that Dependabot did not open; the others get a read-only token and run `cerberus report` without posting, as in S9b.
- `cerberus report --post` checks, before it writes a file or calls a write endpoint, that the trace's head is `--head-sha` and that the pull request, read from the API, is at that head, on this repository and from the expected head repository, and that the trace's fork flag matches the pull request (`internal/app/post.go:76`). It then posts only bodies built by `internal/report`. A fork's passing result is posted as `neutral`, because the fork could edit the workflow that made it.
- All GitHub calls go through `internal/forge/github`, a client on `net/http` that the depguard rule `forge-is-stdlib-only` (`.golangci.yml:102`) limits to the standard library and `internal/review` (ADR 0008).
- `.github/workflows/cerberus-fork.yml` is the `workflow_run` caller of `post-fork.yml`. It runs from the default branch and builds the tool from the default branch's tip, so a fork cannot change either. Analyze uploads the pull request number as `cerberus-pr` (`review.yml:164`), because `workflow_run` lists no pull request for a fork; the poster accepts only a plain decimal number and lets the API check decide.
- Reason is still not built; `review.yml:180` marks its place for S11.

## As built in S11

- Reason is built (`review.yml:227`). It runs after Analyze for a same-repository pull request not opened by Dependabot, downloads only the `cerberus-pack` artifact, which Analyze uploads only when Reason will run, and uploads `model.json` as `cerberus-reason`, kept for one day. Report still needs only Analyze and does not read `cerberus-reason` until S12. The output is `model.json`, not the `llm.json` named in the table above.
- The model key is in the environment of the step that checks it is set and of the `cerberus reason` step, nowhere else. Without the secret every later step is skipped and the job passes.
- harden-runner runs in block mode in Reason (`review.yml:250`). Each allowed host is named with the step that needs it: GitHub (`github.com`, `api.github.com` and three `githubusercontent.com` hosts, for the tool and setup-go), the Go toolchain (`go.dev`, `dl.google.com`, `proxy.golang.org`, `sum.golang.org`), the artifact store (`results-receiver.actions.githubusercontent.com` and its storage accounts `productionresultssa0` to `productionresultssa19.blob.core.windows.net`, not every Azure account) and `api.anthropic.com`. This narrows egress, but the model host is not the only place data can go: `github.com`, `api.github.com` and the artifact accounts accept writes from anyone with a token, so code that ran with the key in reach could still send it there. What keeps the key safe is that only the binary built from the base branch reads it. Analyze and Report stay in audit mode.
- Two departures from the decision above. Reason checks out and builds the tool from `cerberus-ref`, as Analyze and Report do, because a binary built in Analyze could not be trusted in the job that holds the key; it never checks out the pull request. And its token has `contents: read`, not `permissions: {}`, so checkout can fetch the tool. `GITHUB_TOKEN` reads only the repository the workflow runs in, so this holds where the tool's own repository runs its review; in a consumer's repository the token cannot read a private tool repository, and the permission costs the consumer read access to its own code, which Reason does not need. The token is handed to checkout only, never to the step with the key, and it cannot write. A public tool repository, or a release download, would let Reason return to `permissions: {}`.
