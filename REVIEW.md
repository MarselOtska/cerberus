# Reviewing a pull request

What a reviewer checks before approving. The tiers and hard rules are defined in [AGENTS.md](AGENTS.md).

## Every pull request

- **Tier.** The template states a tier, and it is right. A change that touches any T3 path is T3, however small.
- **Tests.** New behaviour has tests; a bug fix has a test that fails without the fix. Tests are table tests compared with `go-cmp`. No testify.
- **`just check` passes**, and CI is green. `just check` runs the same checks as CI.
- **Pinned actions.** Every `uses:` in a workflow is pinned by full commit SHA with the version in a comment. New workflows start from `permissions: {}`.
- **DCO.** Every commit has a `Signed-off-by` line.
- **Hard rules.** No `panic`, no `fmt.Print*`, `os.Getenv` only in `internal/config`, PR content handled only as `review.Untrusted`.

## T3 pull requests

- **Threat check.** The description names the threats from T1 to T10 the change touches and why it does not weaken them. Until `docs/threat-model.md` lands (S9), the author lists the threats considered.
- **Different reviewer.** The reviewer is a different model or person than the author.
- **Privilege split.** Report still cannot import `internal/reason` or a model SDK; Reason's GITHUB_TOKEN still has no permissions and is never passed to a step; Analyze still has no secrets. Check workflow `permissions:` and `env:` blocks as well as Go imports.
- **Cite-or-drop.** No path lets a model finding reach Report without passing Verify.
- **Prompt changes.** A system-prompt change comes with a new bench run and an updated `bench/RESULTS.md` (D11).
- **depguard.** A change to the depguard rules in `.golangci.yml` is explained, and it does not loosen a rule without a recorded reason.
