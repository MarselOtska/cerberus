# Cerberus

A security gate for pull requests in repositories that coding agents work on.

**Status:** pre-alpha. The CLI runs the deterministic agent-file rules and the workflow scanners on a local repository. The GitHub Action and the model step do not exist yet.

Cerberus checks a pull request for poisoned agent instructions (`AGENTS.md`, `CLAUDE.md`, `.cursor` rules, skills, MCP configs), hidden Unicode, unsafe GitHub workflows, secrets, and risky dependency or MCP additions. It runs as a GitHub Action or a CLI.

## How it is split

Cerberus runs as three jobs, and each job holds only what it needs:

1. **Analyze** has no secrets. It runs deterministic rules and wraps zizmor, actionlint, gitleaks and osv-scanner.
2. **Reason** has the model API key, no tools, and a GITHUB_TOKEN with no permissions (`permissions: {}`), never passed to a step. The model reads a packed context.
3. **Report** has the GitHub write token and no model key. It posts only findings that passed verification.

Verification is cite-or-drop: every model finding must quote text that exists verbatim in the diff, or it is dropped before anything is posted. Pull requests from forks get no model step at all; they get the deterministic checks only.

## Security goal

The pipeline that would enforce it does not exist yet, so this is a goal, not a tested property.

Design goal: prompt injection in a pull request cannot suppress Cerberus's deterministic findings, cannot read its secrets, and cannot make it write anything except a finding whose quote exists verbatim in the diff. It can still make the model miss something, or report a false finding that quotes real text from the diff; the deterministic rules are the floor.

## Run it locally

Inside a git repository, `cerberus scan` checks what the current branch adds on top of `main`. It reads committed history only, so commit the change first:

```sh
cerberus scan                            # HEAD against main
cerberus scan --base origin/main --fail-on medium
cerberus scan --trace /tmp/cerberus-trace
cerberus replay /tmp/cerberus-trace      # same findings, no repository needed
cerberus report --sarif out.sarif --summary summary.md /tmp/cerberus-trace  # replay, plus SARIF and a Markdown summary
cerberus doctor                          # git, the sandbox and the scanners
```

`--fail-on` takes `high` (the default), `medium`, `low` or `none`. Findings below that severity are reported as advice and do not block. `--trace` writes what the scan read into a new or empty directory, so a run can be replayed from a bug report. The diff is stored as `diff.patch`; the JSON files hold commit messages, file contents and findings base64-encoded, so the JSON never carries raw pull request text.

### Scanners

A change that adds or edits a workflow or an action also runs zizmor 1.29.0 and actionlint 1.7.12, which must be installed at those versions; a scanner that is missing, crashes, times out, reports another version or lies inside the repository under review stops the scan with an error instead of passing. Only findings the change adds are reported, and a pull request cannot silence them with its own ignore comments or config files. A file zizmor cannot parse is reported as `zizmor/not-audited`. On Linux the scanners run under Landlock, with no TCP access, and no UDP access from kernel ABI 10. macOS has no network sandbox, so there they run with a timeout and resource limits only, and the report says so. `--require-sandbox` turns reduced isolation into an error before any scanner runs. `--no-scanners` skips them and says so in the report.

Exit codes: 0 means no finding blocked the change, 1 means a finding blocked it, and 2 means an error (a bad flag, a ref that does not name a commit, a blob over the size cap, or a failed doctor check).

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md) and [AGENTS.md](AGENTS.md). Design decisions are in [docs/adr](docs/adr/README.md). To report a vulnerability, see [SECURITY.md](SECURITY.md).

## License

Apache-2.0. See [LICENSE](LICENSE).
