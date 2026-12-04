# 9. Suppressions and the code owner override

- Status: Accepted
- Date: 2026-11-29

## Context

A deterministic rule is sometimes wrong for a repository: a rule that flags a known, reviewed file, or a scanner finding the team has accepted. Without a way to say so, the only choices are to lower `fail_on` for every finding or to stop running Cerberus. A finding can also be right and still acceptable for one change, once someone responsible for that path has looked at it.

Both escape hatches are what an attacker wants. A pull request that adds a poisoned `AGENTS.md` would like to add the comment or the config entry that silences the finding on it (T1, T5). An override that trusts the event payload or the trace would let a fork forge an approval (T4).

## Decision

**Suppressions** come in two forms, and nothing a pull request adds can suppress a finding in that same pull request.

- A `suppressions` list in `.cerberus.yaml`, read from the base tip only (ADR 0004): each entry has a `rule`, a `path` (exact, or a directory prefix ending in `/`) and a `reason`. It may suppress any severity, Critical included, because it was reviewed when it reached the base branch. At most 100 entries; a rule ID must be one Cerberus emits, a path at most 512 bytes and relative, a reason 1 to 200 runes (`internal/suppress/suppress.go:26`, `internal/config/config.go:261`).
- A `cerberus-ignore RULE: reason` comment on the finding's line or the line above it, in the head file (`internal/suppress/suppress.go:203`). It counts only when the diff added neither the comment line nor the finding's line, and the base file at the same path already holds what the comment covers: a line equal to the finding's line for a comment on that line, or the comment line immediately followed by the finding's line for a comment above it (`internal/suppress/match.go:144`, `:273`). So a pull request cannot add the comment, move it in by a rename, bring it from another file, or rewrite the line under an old comment: base never held the comment followed by the new text. The pair may sit at other line numbers in base, so a comment and its line that move together, both unchanged, keep the suppression; their text and their adjacency are both base content. It never suppresses a Critical finding, a finding on pull request text (`pr://`), or a finding on a binary file.
- A model finding (`model/*`) is never suppressed: it only advises (ADR 0005).
- No suppression applies on a path whose scan was withheld, so the replay sees the same set (`internal/app/replay.go:143`).

Suppression runs inside `evaluate` (`internal/app/app.go:60`), the function Analyze and Report's replay share, so the trace records every file read it needs and Report recomputes the same result. The entries travel in the trace's `suppressions` key and are validated again on decode (`internal/app/trace.go:506`). The trace format stays 5: the key is required, and an older decoder refuses it as unknown.

What a reader sees: the summary comment names each suppressed finding, at most 20 and within a quarter of the comment, with its rule, path, line, source (config or inline) and reason in code spans (`internal/report/comment.go:280`). The check run and the terminal give the count only. SARIF carries the suppressed results with a `suppressions` entry of kind `external` (config) or `inSource` (inline) and no justification, so no file text reaches the Security tab (`internal/report/sarif.go:224`). Fingerprints are numbered by line over kept and suppressed results together, so suppressing one of several identical findings leaves the others' fingerprints alone (`sarif.go:203`).

**The code owner override** lets a code owner's approval of the head commit stand in for a failing finding.

- Who counts (`internal/decide/override.go:42`): the reviewer's latest review that is `APPROVED`, `CHANGES_REQUESTED` or `DISMISSED`, ordered by submit time then ID, must be `APPROVED` and for the head commit the trace is bound to. The reviewer must not be a bot or the pull request's author, must have a login of GitHub's shape (letters, digits, hyphens and, for managed users, underscores), and the association `OWNER`, `MEMBER` or `COLLABORATOR`. That association plus an `@login` entry in the base CODEOWNERS is the whole check; write access is not verified separately. A pull request author that is empty or not a login applies no override at all (fail closed, `internal/app/override.go:25`).
- What it covers (`internal/decide/override.go:125`): a finding with a file path, at or above `fail_on`, below Critical, not `model/*`, and not already suppressed, whose path's owners on the base branch's CODEOWNERS (`internal/rules/agt002.go:517`) include that reviewer as an `@login`. Team owners and email owners never match: `GITHUB_TOKEN` cannot read team membership.
- Effect: the finding stays shown, with the fixed sentence "Approved by code owner @login at <7 hex>." added to its message. It no longer counts toward Fail, only toward Advise (`internal/decide/override.go:173`), so a change whose every failing finding was overridden is Advise.
- Where it runs: only on `cerberus report --post`, after the pull request is bound to the trace's head commit and found open (`internal/app/report.go:120`). Report reads the reviews itself from `GET /pulls/{n}/reviews` (`internal/forge/github/api.go:198`), never from the trace or the event. A failed read, including a list past the client's cap of 40 pages of 25, applies nothing and says "Code owner approvals could not be read; none were applied." (`internal/app/override.go:14`). The fork poster also posts with `--post`, so a fork's pull request gets the override from the poster's own API read. What Report verifies from the API: the review's state, its commit, that the reviewer is not a bot and not the author, the association, and that the pull request is open at the bound head. What it trusts: the base files recorded in the trace, CODEOWNERS included, because the base commit is not compared (`internal/app/post.go:77`). A fork's forged trace can therefore name any login as an owner, but the approval must still be a real `APPROVED` review of the head commit by an owner, member or collaborator; a forged trace could drop the findings outright anyway, and a fork's passing result stays a neutral check.
- An approval, a changes-requested review or a dismissed review re-runs the workflow without the model (`.github/workflows/cerberus.yml`, input `review-rerun` of `review.yml`, `--model-skipped review`): model findings are absent from the comment until the next push, which the summary says. Such a run resolves no inline thread, and neither does one whose Reason job did not run (`--model-skipped not-run`): the model findings of the run before would look gone, and a resolved thread counts as posted, so resolving them would hide them for good. The same holds for a run whose model review failed or whose output was rejected, since a pull request can make the model refuse or break its output (`internal/app/model.go:67`). A comment review does nothing; a changes-requested review re-runs so that it takes back that reviewer's earlier approval. Review events on a fork's pull request are skipped; that skip is hygiene, since a fork's pull request runs the fork's own copy of `cerberus.yml`, and the real guard is the base-branch fork poster, which posts only for `pull_request` runs (`.github/workflows/cerberus-fork.yml`). A fork picks up an approval on its next push or a manual re-run.

`internal/decide` and `internal/suppress` stay pure: the depguard rules `decide-is-pure` and `suppress-is-pure` (`.golangci.yml:180`, `:193`) keep them off the network, the file system and the model.

## Consequences

- A team can accept a finding without lowering `fail_on`, and only through a reviewed change to the base branch or a line that already exists there.
- A code owner can unblock one change without a config edit. The approval is pinned to a commit: a new push needs a new approval.
- An approval, a changes-requested review or a dismissal re-runs the deterministic checks only, so review activity adds runner time but no model calls.
- Code owners given as teams cannot override. A repository that uses only team owners gets no override until Cerberus can read membership with a token that has `read:org`.
- How GitHub Code Scanning shows a suppressed SARIF result has not been checked against a live repository.

## Alternatives considered

- **Suppressions added by the same pull request** (a new inline comment or a new config entry that applies at once). Rejected: that is exactly what an attacker adds next to a poisoned file (T1).
- **Team owners count**, by reading team membership. Rejected for now: `GITHUB_TOKEN` cannot read it, and a separate token with `read:org` in Report widens what the write job holds.
- **Overriding or inline-suppressing Critical.** Rejected: a Critical finding is a poisoned instruction or a live secret, where one approval is not enough. Only a base config entry, itself reviewed, can suppress it.
- **Narrowing the fail policy** (an override that turns Fail into Pass, or that changes `fail_on`). Rejected: an overridden finding stays visible and the outcome is Advise, so the approval is on the record and the policy itself is unchanged.
- **Reading approvals from the trace or the event payload.** Rejected: a fork controls both (T4). Report reads them with its own token.
