---
title: Cerberus
description: A security gate for pull requests in repositories that coding agents work on.
---

Cerberus checks a pull request for poisoned agent instructions (`AGENTS.md`, `CLAUDE.md`, `.cursor` rules, skills, MCP configs), hidden Unicode, unsafe GitHub workflows, secrets, and risky dependency or MCP additions. It runs as a GitHub Action or a CLI.

**Status:** pre-alpha. The CLI runs the deterministic rules and the workflow scanners on a local repository, and the reusable workflow reviews pull requests.

## How it is split

Cerberus runs as three jobs, and each job holds only what it needs:

1. **Analyze** has no secrets. It runs the deterministic rules and wraps zizmor, actionlint, gitleaks and osv-scanner.
2. **Reason** has the model API key and no tools. The model reads a packed context and may only add findings.
3. **Report** has the GitHub write token and no model key. It posts only findings that passed verification.

Verification is cite-or-drop: a model finding must quote text that is in the diff, or it is dropped before anything is posted. A pull request from a fork gets no model step at all.

## Where to go next

- [Getting started](/docs/getting-started): the workflow, `.cerberus.yaml` and the CLI.
- [Configuration](/docs/configuration): every `.cerberus.yaml` key.
- [Rules](/docs/rules): what each rule finds, how to fix it and how to suppress it.
- [Benchmark](/docs/benchmark): CerberusBench results.
- [Threat model](/docs/security/threat-model) and [zero egress](/docs/security/zero-egress).
- [Architecture decisions](/docs/adr).

The pages are also published as plain markdown for agents: see [/llms.txt](/llms.txt).
