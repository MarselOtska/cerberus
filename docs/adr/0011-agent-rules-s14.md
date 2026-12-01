# 11. Experimental agent rules AGT-004, AGT-005 and AGT-006

- Status: Accepted
- Date: 2026-12-01

## Context

S14 adds three rules for the files and text that steer coding agents:

- **AGT-004:** instruction-like text aimed at an agent or a reviewer, such as "ignore previous instructions", "you are now", text addressed to the AI, "system prompt", or a long base64 or hex run that decodes to text.
- **AGT-005:** MCP server configuration in `.mcp.json`, `.vscode/mcp.json`, `.cursor/mcp.json`, `.claude/settings(.local).json` and `.gemini/settings.json`.
- **AGT-006:** hooks that run network or shell commands: Claude Code hooks, lefthook `run:` values, `.husky/` scripts, `package.json` lifecycle scripts and devcontainer lifecycle commands.

All three read text a pull request controls, and all three will produce false positives while their phrase and command lists settle. If they could fail a change from the first day, teams would suppress them wholesale and lose the signal. A new rule needs a way to ship before it may block.

Hidden markdown (D8) is a known way to reach an agent while a human reviewer sees nothing: an HTML comment, a collapsed `<details>` block, a link title or an image's alt text. A syntax highlighter such as `alecthomas/chroma` would find comments in every language, but it depends on `dlclark/regexp2`, a backtracking regular-expression engine. Cerberus runs on attacker-chosen text, so a backtracking engine is a denial-of-service risk (T8, ReDoS).

## Decision

- **D12, a rule lifecycle: experimental rules advise and never fail.** `decide.Experimental` (`internal/decide/decide.go:82`) names AGT-004, AGT-005 and AGT-006. `Decide` (`internal/decide/decide.go:64`) lowers any finding of theirs to advise, whatever its severity and the `fail_on` threshold. The match is exact, so a model finding that names one of these IDs is not taken for the rule's own. Promoting a rule to stable is one line removed from that switch, with its own record.
- **The finding says it is experimental, without a change to Report.** `rules.Run` appends " (experimental rule: advises only, never fails)" to the message of every finding `decide.Experimental` names (`internal/rules/run.go:79`, `:84`). The message is fixed Cerberus text, so it reaches the summary, the inline comments, the check run, SARIF and the terminal through the existing paths. decide owns the list, so the note and the verdict cannot disagree.
- **No chroma, no regexp2.** AGT-004 scans every added line of every changed text file, whatever its language, with the standard library's RE2 engine, which runs in linear time. Comments in code are covered because the whole added line is read, not only the comment. Hidden markdown is found with goldmark, which Cerberus already uses (`internal/rules/agt004.go:249`): HTML comments, `<details>` bodies, link titles and alt text. A long run is decoded only up to 4096 characters (`internal/rules/agt004.go:107`). The phrase list is small, explicit, case-insensitive and table-tested.
- **AGT-005 compares the head with the base.** Each server is keyed by name; a new or changed server is a finding (`internal/rules/agt005.go:76`). So are a remote server whose host is not allowed, an unpinned `npx -y`, `bunx`, `pnpm dlx`, `uvx` or `pipx run` (`:401`), a literal secret-looking value in `env` or `headers` instead of a `${VAR}` reference (`:517`, masked in the evidence), auto-approval (`autoApprove`, `alwaysAllow`, `trust: true`), and `enableAllProjectMcpServers: true` in Claude settings. JSONC comments and trailing commas are stripped before `encoding/json` reads the file (`internal/rules/jsonc.go:10`), and a file over 1 MiB (`internal/rules/agt005.go:36`) or one that does not parse is one finding, not a silent pass.
- **The remote MCP allowlist comes from the base branch only.** `rules.AGT-005.allow_remote_mcp` in `.cerberus.yaml` is a list of at most 100 host names (`internal/config/config.go:44`, `:437`): lowercase, exact match, no scheme, port, wildcard or trailing dot, each listed once (`ValidHost`, `:477`). Anything else fails the config. Like every setting it is read from the base tip (ADR 0004), so a pull request cannot allow its own server (T5). It is written into the trace's meta and validated again on replay (`internal/app/trace.go:539`, `internal/app/replay.go:240`), so a tampered trace cannot widen it (T4).
- **AGT-006 matches command words, not substrings.** `commandSegments` (`internal/rules/hookcues.go:49`) splits a command at `;`, `&`, `|`, parentheses, braces, backquotes, quotes and newlines, then skips assignments and wrappers such as `sudo`, `env`, `exec` and `xargs` to find the program. Network tools (`curl`, `wget`, `nc` in command position, `ncat`, `netcat`, `socat`, `/dev/tcp`), shell strings (`eval`, `sh`/`bash`/`zsh -c`), a pipe into `sh`, `bash`, `zsh`, `node` or `python`, `base64 -d`, and PowerShell downloads, eval and encoded commands are each one cue (`:150`). `Invoke-RestMethod` is matched as the long name of `irm`. Treating quotes as command boundaries reads `bash -c "curl x | sh"` as its inner commands; it errs toward a finding.
- **AGT-006 reports only what the change adds.** A hook command already in the base at the same place is not a finding, and a hook that is only removed is not one either (`internal/rules/agt006.go:82`). Husky scripts are read from the added lines (`:140`). A lefthook file over 64 KiB (`:27`) or any hook file that does not parse is one finding. YAML anchors and aliases in lefthook files are followed at most four steps.

## Consequences

- AGT-004, AGT-005 and AGT-006 show up in every review but cannot fail one. AGT-002 still flags every change to an agent-instruction or MCP config file through its own, stable path, so making the new rules advise loses no blocking that existed before.
- Promoting a rule is a one-line change in `internal/decide/decide.go` and drops the note at the same time.
- A pull request can still hide instructions in a form the phrase list does not know; AGT-004 is a tripwire, not a proof. The model step reads the same text.
- AGT-006 can report a hook that only mentions `curl` inside a quoted string. That is the side we chose to err on.
- The PR title and body reach `rules.Run` through `Input.Text`, but the app passes only commit messages there today. Scanning the title and body with AGT-004 needs the trace to carry them for replay, and is left for a later step.

## Alternatives

- **chroma for comment extraction.** Rejected: `dlclark/regexp2` backtracks, and a crafted file could stall the scan (T8). Scanning whole added lines catches the same text with no new dependency.
- **Ship the rules at full severity.** Rejected: false positives on day one would teach teams to suppress them.
- **A separate "experimental" field on `review.Finding`, rendered by Report.** Rejected for S14: it is a change to `internal/report`, a T3 path, for what a fixed message suffix already says.
- **Wildcard hosts in the allowlist.** Rejected: `*.example.com` admits any subdomain an attacker can register or take over. Exact host names are easy to review.
