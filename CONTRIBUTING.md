# Contributing

Thanks for helping. Cerberus is pre-alpha, so expect things to move.

## Setup

1. Install [mise](https://mise.jdx.dev/) and run `mise install` in the repository root. It installs the pinned versions of Go, golangci-lint, just, lefthook, actionlint, zizmor and gitleaks from `mise.toml`.
2. Run `lefthook install` to add the git hooks. The pre-commit hook runs gitleaks, the format check and workflow lint; the pre-push hook runs `just check`.
3. Run `just check`. `just check` runs the same checks as CI, and it must pass before you open a pull request.

Read [AGENTS.md](AGENTS.md) for the layout, the change tiers and the hard rules. They apply to people as well as agents.

## Pull requests

- State the tier (T0 to T3) in the pull request template. T3 changes need a threat check and a review by a different model or person than the author.
- Add or update tests. Use table tests and `go-cmp`; do not add testify.
- Pin any GitHub Action you add by full commit SHA.
- Keep a pull request to one change.
- Title the pull request as a [Conventional Commit](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `perf:`, `security:`, `docs:`, or `refactor:`, `test:`, `build:`, `ci:`, `chore:`), since the squash commit takes its subject from the title. release-please reads those subjects on `main` to pick the next version and write `CHANGELOG.md`: `feat` bumps the minor version, `fix`, `perf`, `security` and `docs` the patch, and a `!` or a `BREAKING CHANGE:` footer the minor version until 1.0.0 (ADR 0016). A `Release-As: X.Y.Z` footer sets the version outright, so a maintainer checks the version on the release pull request before merging it; the only pre-release form a release builds is `X.Y.Z-rc.N`.

## Sign-off (DCO)

Every commit must carry a Developer Certificate of Origin sign-off. Use `git commit -s`, which adds a line like:

```
Signed-off-by: Your Name <you@example.com>
```

The sign-off states that you have the right to submit the change under the project's license. See <https://developercertificate.org/>.

We chose the DCO over a Contributor License Agreement. A DCO needs no separate signing step and no legal review for contributors, and it is enough for an Apache-2.0 project that does not plan to relicense.

## New rules

A new detection rule ships as `experimental` first (D12). An experimental rule advises only: it never fails a check. After one minor release as experimental, and with its false-positive rate known from CerberusBench and reports, it can move to `stable`.

Include in a new rule's pull request: the rule ID, positive and negative fixtures in `testdata/`, and a short description of what it catches and what it does not.

## Reporting false positives

Use the "False positive" issue form. Redact anything sensitive before you paste a snippet.
