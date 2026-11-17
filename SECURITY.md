# Security policy

## Reporting a vulnerability

Report vulnerabilities privately through GitHub private vulnerability reporting: open the repository's **Security** tab and choose **Report a vulnerability**. Do not open a public issue, pull request or discussion.

Maintainers: enable private vulnerability reporting in the repository settings before the repository goes public.

Include what you found, how to reproduce it, and the Cerberus version or commit. We aim to acknowledge a report within seven days and will keep you informed while we work on a fix. We credit reporters in the advisory unless you ask us not to.

## Scope

In scope:

- Cerberus code in this repository: the CLI, the GitHub Action and its workflows.
- Any way a pull request can suppress a deterministic finding, read a secret held by any Cerberus job, or make Cerberus post or write anything other than a verified finding.
- Ways to break the privilege split between the Analyze, Reason and Report jobs.
- Release artifacts and their provenance.

Out of scope:

- The model missing a finding. This is a known limit: the deterministic rules are the floor, and a missed detection is a bug or a false negative, not a vulnerability. Report it as an issue.
- Vulnerabilities in the scanners Cerberus wraps (zizmor, actionlint, gitleaks, osv-scanner) or in the model provider. Report those upstream.
- Repositories that run Cerberus with a modified workflow or configuration that removes its protections.

## Supported versions

Cerberus is pre-alpha. Only the latest commit on `main` gets fixes.

## Bounty

There is no bug bounty.
