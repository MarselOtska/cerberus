# 2. Positioning and name

- Status: Accepted
- Date: 2026-11-16

## Context

Coding agents now read instruction files (`AGENTS.md`, `CLAUDE.md`, `.cursor` rules, skills, MCP configs) straight from the repository and act on them, often inside CI workflows that hold secrets. A pull request that changes those files changes what the agent does. General AI code review tools look for bugs in code; existing scanners look at workflows, secrets or dependencies. Local agent-config scanners (snyk/agent-scan, cisco mcp-scanner, skill-scanner) do scan the content that steers agents, but they run against installed configs, not as a pull request gate with a privilege split.

We also need a name that will not collide with an existing AI-agent project, because the Go module path is baked into every import (D16).

## Decision

Cerberus is agent-era pull request security: a gate for content that steers coding agents and for the workflows that run them.

It composes with general AI code review (an open code review tool, or any other) and with existing scanners. It does not replace them. It wraps zizmor, actionlint, gitleaks and osv-scanner, and adds:

- agent-instruction rules AGT-001 to AGT-008;
- the three-job privilege split: Analyze (no secrets), Reason (model key, no tools, and a GITHUB_TOKEN with no permissions (`permissions: {}`), never passed to a step), Report (GitHub write token, no model key);
- cite-or-drop verification: a model finding is posted only if it quotes text that exists verbatim in the diff.

The design goal we state, everywhere a claim appears (D2). Nothing runs yet, so it is a goal, not a tested property:

> Design goal: prompt injection in a pull request cannot suppress Cerberus's deterministic findings, cannot read its secrets, and cannot make it write anything except a finding whose quote exists verbatim in the diff. It can still make the model miss something, or report a false finding that quotes real text from the diff; the deterministic rules are the floor.

We make no claim of immunity to prompt injection.

### Name (D16)

"Aegis" was rejected on 2026-11-16. The GitHub account `aegis-dev` and the npm package `aegis` are taken, and two AI-agent projects already use the name:

- GanyuanRan/Aegis (1,443 stars, MIT): "Make AI coding agents architecture-aware".
- Justin0504/Aegis (523 stars, MIT): "Runtime policy enforcement for AI agents".

We chose **Cerberus**. The three-headed guard of the gate maps to the three-job split.

Known overlap: about 3,167 GitHub repositories match the name, including YagamiiLight/Cerberus (642 stars, a vulnerability scanner) and pyeve/cerberus (Python data validation). The Homebrew formula and cask names are free; the npm name `cerberus` is taken. The module lives under the maintainer's account, `github.com/MarselOtska/cerberus`, so the overlap does not affect imports.

## Overlap check

Checked on 2026-11-16 through the GitHub API. The "what it does" column comes from the maintainer's prior knowledge plus the API metadata; the code of these projects was not read in S1.

| Repository | Stars | License | Last push | What it does | How Cerberus differs |
|---|---|---|---|---|---|
| boostsecurityio/poutine | 535 | Apache-2.0 | 2026-10-21 | Go scanner for CI pipelines, with Rego rules. The closest Go prior art. | Poutine scans pipelines, not agent instructions, and has no model step. |
| boostsecurityio/lotp | 163 | Apache-2.0 | 2026-07-31 | Catalogue of tools that execute repository configuration ("living off the pipeline"). | A data source for AGT-006, not a competing tool. |
| ossf/scorecard | 5,840 | Apache-2.0 | 2026-11-16 | Repository posture checks, including Dangerous-Workflow. | Scorecard gives a posture score; Cerberus gates individual pull requests. |
| reviewdog/reviewdog | 9,742 | MIT | 2026-11-16 | Posts linter output as review comments and maps it to diff lines. | A reference for `internal/report`; it has no detection of its own. |
| anthropics/claude-code-security-review | 6,924 | MIT | 2026-02-11 | LLM security review as a GitHub Action. | Per its README, one job runs the model with write access; no quote verification found in the docs — verify before citing. A baseline for CerberusBench. |
| snyk/agent-scan | 3,242 | Apache-2.0 | 2026-11-13 | Local scanner for MCP and agent configs. Formerly invariantlabs-ai/mcp-scan, now redirected to Snyk. | Runs locally against installed configs; it is not a pull request gate. |
| cisco-ai-defense/mcp-scanner | 1,118 | Apache-2.0 | 2026-11-15 | Local MCP server scanner. | Not a pull request gate. A candidate optional adapter. |
| cisco-ai-defense/skill-scanner | 2,732 | NOASSERTION | 2026-11-15 | Local scanner for agent skills. | Not a pull request gate. A candidate optional adapter; its license must be checked before any reuse. |
| meta-llama/PurpleLlama | 4,481 | NOASSERTION | 2026-11-13 | Security tools for LLMs, including the PromptGuard classifier. | A possible extra signal for AGT-004 in zero-egress mode. Its license must be checked first. |
| zizmorcore/zizmor | 7,063 | MIT | 2026-11-16 | Static analysis of GitHub Actions workflows. | Cerberus wraps zizmor; it does not compete with it. |

## Consequences

- The launch must not claim that nobody ships this. Several tools cover parts of the space.
- The differentiators we state are: placement as a pull request gate, the agent-instruction rules, the privilege split, and cite-or-drop.
- Scanner integrations wrap upstream tools and credit them. When an upstream tool covers a check, we call it rather than reimplement it.
- Any reuse of skill-scanner or PurpleLlama waits for a license check.
- Fork pull requests get no model step (D4), so for forks Cerberus is the deterministic rules and the wrapped scanners only.

## Alternatives

- **A general AI code reviewer.** Crowded, and it would put the model key and write access in the same place, which is the design we are trying to avoid.
- **A local agent-config scanner.** Snyk and Cisco already ship these, and a local scan does not stop a malicious pull request from being merged.
- **Keep the name Aegis.** Rejected for the collisions listed above.
