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

A repository that calls the workflow from this one names it as `MarselOtska/cerberus/.github/workflows/review.yml@<commit SHA>` and passes the same SHA as `cerberus-ref`.

### Pull requests from forks

A fork's pull request gets no secrets and a read-only token, so it is reviewed by the deterministic rules and scanners only, and its comments are posted afterwards by `.github/workflows/cerberus-fork.yml`, a `workflow_run` workflow that runs from the default branch and never checks out the fork's code. Copy that file too.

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
