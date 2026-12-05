---
id: WF-AI
severity: high
category: workflows
stage: experimental
incidents: []
fix: "Give the job read-only permissions, or run the agent only on events that collaborators trigger."
suppress: "A suppressions entry in the base branch's .cerberus.yaml with rule WF-AI, the path and a reason (ADR 0009). An inline cerberus-ignore comment counts only where the base branch already holds it with the same line, so it cannot cover a line the pull request adds."
---

# WF-AI: AI agent steps on events an outside user can trigger, with a write token

WF-AI reads each workflow under `.github/workflows/` and reports a step that runs an AI agent, such as `anthropics/claude-code-action`, `google-github-actions/run-gemini-cli`, `openai/codex-action`, or a `claude`, `codex` or `gemini` command in a `run:` step, when both hold:

- the workflow runs on an event an outside user can trigger: `pull_request_target`, `issue_comment`, `issues`, `pull_request_review`, `pull_request_review_comment`, `discussion`, `discussion_comment` or `workflow_run`;
- the job's token can write: its permissions, or the workflow's, grant `write` or `write-all`, a GitHub token or PAT from secrets other than `GITHUB_TOKEN` reaches the step as an input such as `token` or `github_token`, or as `GH_TOKEN` and the like in its or the job's `env` (a model credential such as `claude_code_oauth_token` does not count), or neither sets permissions, which leaves the repository's default token.

The agent then reads text that user wrote while it holds a token that can write to the repository. A step the base workflow already had, in the same job with the same kind of token, is not reported. A job's `if:` condition and an action's own checks on who triggered it are not read. A workflow that does not parse, or uses an anchor, alias, merge key or tag, is one finding (ADR 0012).

The rule is experimental (D12): its findings say so and advise, and never fail a change, whatever `fail_on` says.
