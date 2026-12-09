---
title: Getting started
description: Run Cerberus on pull requests, configure it with .cerberus.yaml, and run the CLI locally.
---

Cerberus is pre-alpha. This page follows the workflows and the CLI as they are in the repository today.

## Install the CLI

```sh
go install github.com/MarselOtska/cerberus/cmd/cerberus@latest
cerberus doctor    # git, the sandbox and the scanners
```

This builds from source with Go 1.26.11 or later.

### Or install a release binary

From the first release on, each [GitHub release](https://github.com/MarselOtska/cerberus/releases) has archives for linux, darwin and windows on amd64 and arm64 (`zip` for windows), a `checksums.txt`, and a build provenance attestation for each of them. Building from source above stays supported. On Windows the scanners run without a sandbox, so a change that needs one fails with an error and `--require-sandbox` fails before anything runs; run Cerberus in CI on Linux. Verify before you run:

```sh
gh release download v0.5.0 --repo MarselOtska/cerberus --pattern 'cerberus_*_linux_amd64.tar.gz' --pattern checksums.txt
sha256sum --check --ignore-missing checksums.txt
gh attestation verify cerberus_0.5.0_linux_amd64.tar.gz --repo MarselOtska/cerberus \
  --signer-workflow MarselOtska/cerberus/.github/workflows/release.yml \
  --source-ref refs/heads/main --deny-self-hosted-runners
tar -xzf cerberus_0.5.0_linux_amd64.tar.gz cerberus
./cerberus --version
```

Replace v0.5.0 with the release you want. How releases are built and attested is in [ADR 0016](/docs/adr/0016-release-tooling).

A change that adds or edits a workflow also runs zizmor 1.29.0 and actionlint 1.7.12, which must be installed at those versions: a scanner that is missing, crashes or reports another version stops the scan with an error instead of passing, and `--no-scanners` skips them and says so. Secrets are checked with gitleaks 8.30.1 and dependencies with osv-scanner 2.7.1; `cerberus doctor` reports what is installed.

## Scan a branch

Inside a git repository, `cerberus scan` checks what the current branch adds on top of `main`. It reads committed history only, so commit the change first:

```sh
cerberus scan                                   # HEAD against main
cerberus scan --base origin/main --fail-on medium
cerberus explain                                # every rule and its stage
cerberus explain AGT-008                        # one rule's page
```

Exit codes: 0 means no finding blocked the change, 1 means a finding blocked it, and 2 means an error.

## Review pull requests

The review runs as the reusable workflow `.github/workflows/review.yml`, in three jobs with split privileges. This repository calls it from `.github/workflows/cerberus.yml`, which is the template for a caller:

- it runs on `pull_request`, and on `pull_request_review` so that a code owner's approval is picked up;
- it gives the review job `contents: read`, `pull-requests: write` and `checks: write`, and nothing else;
- it passes `cerberus-ref`, a full commit SHA, so the pull request under review cannot choose the tool that reviews it;
- it passes the `ANTHROPIC_API_KEY` secret on as `anthropic-api-key`. Without it the review is the deterministic rules alone.

A repository that calls the workflow from this one names it as `MarselOtska/cerberus/.github/workflows/review.yml@<commit SHA>` and passes the same SHA as `cerberus-ref`. Pin a full 40-character commit SHA of this repository, not a branch or tag, and use the same one everywhere below. To move to a newer Cerberus, change that SHA in a pull request of its own.

### Add it to your repository

This needs the Cerberus repository to be public: the review builds the tool by checking out `MarselOtska/cerberus` with your repository's own `GITHUB_TOKEN`, which can read public repositories only.

Save this as `.github/workflows/cerberus.yml`. Replace both `<CERBERUS_SHA>` with the commit you pin:

```yaml
name: cerberus

on:
  pull_request:
  pull_request_review:
    types: [submitted, dismissed]

permissions:
  contents: read

# Runs that post for one pull request share a group, so they never race on the
# summary comment; a review event that does not re-run gets a group of its own.
concurrency:
  group: >-
    cerberus-${{ github.event.pull_request.number }}${{
    github.event_name == 'pull_request_review' &&
    !(github.event.pull_request.head.repo.full_name == github.repository &&
    (github.event.action == 'dismissed' || github.event.review.state == 'approved' ||
    github.event.review.state == 'changes_requested')) &&
    format('-skip-{0}', github.run_id) || '' }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}

jobs:
  review:
    # A review event re-runs only for an approval, a changes-requested review
    # or a dismissal on a same-repository pull request, so a code owner's
    # approval can override a finding.
    if: >-
      github.event_name == 'pull_request' ||
      (github.event.pull_request.head.repo.full_name == github.repository &&
      (github.event.action == 'dismissed' || github.event.review.state == 'approved' ||
      github.event.review.state == 'changes_requested'))
    permissions:
      contents: read
      pull-requests: write
      checks: write
    uses: MarselOtska/cerberus/.github/workflows/review.yml@<CERBERUS_SHA>
    with:
      cerberus-ref: <CERBERUS_SHA>
      review-rerun: ${{ github.event_name == 'pull_request_review' }}
    secrets:
      anthropic-api-key: ${{ secrets.ANTHROPIC_API_KEY }}
```

The workflow's `name` must stay `cerberus`: the fork poster below listens for runs of a workflow with that name. This repository's own `.github/workflows/cerberus.yml` is the same file with `uses: ./...`, because it reviews itself with the tool at the base commit.

Open a pull request that adds the file. The `cerberus` check run and a summary comment appear on it once the run finishes. To block merging on a failed review, make the `cerberus` check required in a branch ruleset.

### Name code owners for agent files

AGT-002 fails a change that adds a capability to an agent file (a hook, an MCP server, a new skill, a remote URL) or renames one, whether the change is an attack or routine work. The way to clear a routine one is a code owner's approval of the head commit, and that needs an owner for the path. Without one, nobody can clear the failure. Add lines like these to `.github/CODEOWNERS`, with your own GitHub login:

```text
# Agent instructions and configuration: an owner's approval clears AGT-002.
AGENTS.md                         @your-login
CLAUDE.md                         @your-login
GEMINI.md                         @your-login
.claude/                          @your-login
.cursor/                          @your-login
.github/copilot-instructions.md   @your-login
.github/instructions/             @your-login
.github/prompts/                  @your-login
.mcp.json                         @your-login
# The files that decide how Cerberus reviews.
.cerberus.yaml                    @your-login
.github/workflows/                @your-login
.github/CODEOWNERS                @your-login
```

Cerberus reads CODEOWNERS from the base branch, so the file counts only once it is merged. Name people as `@login`: team owners (`@org/team`) and email owners are not supported, because the workflow's token cannot read team membership. The approver cannot be the pull request's author, so a maintainer working alone cannot clear their own change this way: they merge past the failed check, which a required check allows only to someone on the ruleset's bypass list. The README's [code owner approvals](https://github.com/MarselOtska/cerberus#code-owner-approvals) section has the full rules.

### Pull requests from forks

A fork's pull request gets no secrets and a read-only token, so it is reviewed by the deterministic rules and scanners only, and its comments are posted afterwards by a `workflow_run` workflow that runs from the default branch and never checks out the fork's code. In your repository, save this as `.github/workflows/cerberus-fork.yml`, with the same SHA:

```yaml
name: cerberus fork

on:
  # zizmor: ignore[dangerous-triggers] -- the fork's code is never checked out or run; the poster verifies the artifact and binds it to the head SHA before it posts.
  workflow_run:
    workflows: [cerberus]
    types: [completed]

permissions: {}

concurrency:
  group: cerberus-fork-${{ github.event.workflow_run.head_repository.full_name }}-${{ github.event.workflow_run.head_branch }}
  cancel-in-progress: false

jobs:
  post:
    if: >-
      github.event.workflow_run.event == 'pull_request' &&
      github.event.workflow_run.head_repository.full_name != github.repository &&
      github.event.workflow_run.conclusion != 'cancelled'
    permissions:
      actions: read
      contents: read
      pull-requests: write
      checks: write
    uses: MarselOtska/cerberus/.github/workflows/post-fork.yml@<CERBERUS_SHA>
    with:
      run-id: ${{ github.event.workflow_run.id }}
      head-sha: ${{ github.event.workflow_run.head_sha }}
      head-repository: ${{ github.event.workflow_run.head_repository.full_name }}
      cerberus-ref: <CERBERUS_SHA>
```

GitHub runs a `workflow_run` workflow only from the default branch, so this file takes effect once the pull request that adds it is merged. A repository that never takes pull requests from forks can leave it out.

Because a fork can edit the workflow of its own run, a fork's passing result shows as a neutral check, not a green one; a failing result still fails. To close that gap, require the workflow with a repository or organization ruleset ("Require workflows to pass before merging"), so the workflow that runs comes from the ruleset's source and not from the pull request.

On a private repository, under Settings, Actions, General, "Fork pull request workflows": run workflows from fork pull requests on; send write tokens off; send secrets and variables off.

## Configure

Cerberus reads `.cerberus.yaml` from the base branch only, so a pull request cannot change how it is itself reviewed (ADR 0004). A file is optional; without one the check fails on High findings and the model step uses the default model.

```yaml
version: 1
fail_on: high
```

[Configuration](/docs/configuration) lists every key. Editors that read JSON Schema can autocomplete the file from [/schema/cerberus.json](/schema/cerberus.json): with the YAML language server, put this line at the top of the file:

```yaml
# yaml-language-server: $schema=https://raw.githubusercontent.com/MarselOtska/cerberus/main/site/public/schema/cerberus.json
```

## Suppress a finding

A finding the team has accepted is suppressed by a `suppressions` entry in the base branch's `.cerberus.yaml`, or by a `cerberus-ignore` comment that the base branch already holds on the same line. Nothing a pull request adds can suppress a finding in that same pull request (ADR 0009). Each rule's page says how its findings are suppressed.
