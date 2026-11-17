# Cerberus

A security gate for pull requests in repositories that coding agents work on.

**Status:** pre-alpha, Session 1 scaffold. Nothing here runs yet.

Cerberus checks a pull request for poisoned agent instructions (`AGENTS.md`, `CLAUDE.md`, `.cursor` rules, skills, MCP configs), hidden Unicode, unsafe GitHub workflows, secrets, and risky dependency or MCP additions. It runs as a GitHub Action or a CLI.

## How it is split

Cerberus runs as three jobs, and each job holds only what it needs:

1. **Analyze** has no secrets. It runs deterministic rules and wraps zizmor, actionlint, gitleaks and osv-scanner.
2. **Reason** has the model API key, no tools, and a GITHUB_TOKEN with no permissions (`permissions: {}`), never passed to a step. The model reads a packed context.
3. **Report** has the GitHub write token and no model key. It posts only findings that passed verification.

Verification is cite-or-drop: every model finding must quote text that exists verbatim in the diff, or it is dropped before anything is posted. Pull requests from forks get no model step at all; they get the deterministic checks only.

## Security goal

Nothing runs yet, so this is a goal, not a tested property.

Design goal: prompt injection in a pull request cannot suppress Cerberus's deterministic findings, cannot read its secrets, and cannot make it write anything except a finding whose quote exists verbatim in the diff. It can still make the model miss something, or report a false finding that quotes real text from the diff; the deterministic rules are the floor.

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md) and [AGENTS.md](AGENTS.md). Design decisions are in [docs/adr](docs/adr/README.md). To report a vulnerability, see [SECURITY.md](SECURITY.md).

## License

Apache-2.0. See [LICENSE](LICENSE).
