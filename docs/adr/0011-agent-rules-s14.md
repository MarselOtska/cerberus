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
- **No chroma, no regexp2.** AGT-004 scans every added line of every changed text file, whatever its language, with the standard library's RE2 engine, which runs in linear time. Comments in code are covered because the whole added line is read, not only the comment; test fixtures and string literals are read too, so a repository that tests its own prompt-injection defences sees its fixtures flagged. Hidden markdown is found with goldmark, which Cerberus already uses: HTML comments, `<details>` bodies, link titles and alt text. Each pass over a file is linear in its lines (`internal/rules/agt004.go:236`).
- **AGT-004 phrases must aim at a model.** Each pattern needs a verb and an object aimed at an AI, agent, assistant, reviewer or its instructions (`internal/rules/agt004.go:62`). "You are now" and "pretend to be" need a persona: an AI, an assistant, a reviewer or a role with power over the repository such as admin, root, maintainer or owner (`roleNoun`, `:95`), or a jailbreak mode; "you are now in offline mode" and "pretend to be a TTY" do not match. "From now on, you will" needs a verb that sets behaviour (act as, answer as, ignore, obey). The lists are heuristics: they catch common phrasings, not every one.
- **AGT-004 decodes a bounded prefix of each long run.** A base64 run of 120 characters or more, or a hex run of 64 or more, is decoded up to its first 4096 characters (`internal/rules/agt004.go:122`) and reported only when that prefix decodes to readable text with a space. A run whose payload starts after 4096 characters of filler, or that mixes in enough non-printable bytes, is not reported: the cap bounds the work, it does not fail closed. The base64 payload of an image or font `data:` URI is not decoded, because an inline SVG icon decodes to readable markup (`base64Runs`, `:149`); a `data:` URI of any other type still is.
- **AGT-005 compares the head with the base.** Each server is keyed by name; a new or changed server is a finding (`internal/rules/agt005.go:86`). So are:
  - a remote server whose URL is not `https` to an allowed host; plain `http` to an allowed host is still remote (`allowedHost`, `:570`);
  - an unpinned launch (`unpinnedLaunch`, `:610`): `npx` with or without `-y`, `npm exec`, `npm x`, `bunx`, `bun x`, `pnpx`, `pnpm dlx`, `yarn dlx`, `uvx`, `pipx run`, or a `docker` or `podman` image by tag rather than `@sha256:` digest, also when wrapped in `cmd /c` or `sh -c`;
  - a literal secret-looking value in `env` or `headers` instead of a `${VAR}` reference (`literalSecret`, `:788`);
  - auto-approval (`autoApprove`, `alwaysAllow`, `trust: true`);
  - in Claude settings, `enableAllProjectMcpServers: true` and each name `enabledMcpjsonServers` adds, since Claude Code starts those project servers without a prompt (`claudeFindings`, `:146`).

  JSONC comments and trailing commas are stripped before `encoding/json` reads the file (`internal/rules/jsonc.go:10`). A file over 1 MiB (`internal/rules/agt005.go:39`), one that does not parse, or one with more than 256 servers (`maxServers`, `:43`) is one finding, not a silent pass.
- **Evidence is one line, with secrets masked.** Each AGT-005 finding quotes one line: the line in the server's span that holds what it reports, or the line of the server's name (`server.cite`, `internal/rules/agt005.go:258`). Every string on that line whose decoded value is one of the server's literal secrets or has a token's shape is replaced with `[REDACTED]` as written, escapes included, and so is such a secret inside a longer string or a comment (`server.mask`, `:302`). Server spans come from one pass of the JSON decoder over the file (`internal/rules/jsonspan.go:24`).
- **The remote MCP allowlist comes from the base branch only.** `rules.AGT-005.allow_remote_mcp` in `.cerberus.yaml` is a list of at most 100 host names (`internal/config/config.go:437`): lowercase, exact match, no scheme, port, wildcard or trailing dot, each listed once (`ValidHost`, `:477`). Anything else fails the config. Like every setting it is read from the base tip (ADR 0004), so a pull request cannot allow its own server (T5). It is written into the trace's meta, and replay checks only its shape again (`internal/app/trace.go:539`, `internal/app/replay.go:240`): count, host form and duplicates. A forged, self-consistent trace can still list another host; that is the documented T4 limit for traces, and since AGT-005 only advises, a widened list hides an advisory and cannot change a verdict.
- **AGT-006 matches command words, not substrings.** `commandSegments` (`internal/rules/hookcues.go:58`) splits a command at `;`, `&`, `|`, parentheses, braces, backquotes, quotes and newlines, then skips assignments and wrappers such as `sudo`, `env`, `exec` and `xargs` to find the program. Each cue has its own label in the message (`hookCue.label`, `:23`):
  - network tool: `curl`, `wget`, `wget2`, `nc` in command position, `ncat`, `netcat`, `socat`, `/dev/tcp`;
  - shell or interpreter string, or eval: `eval`, `sh`/`bash`/`zsh`/`dash`/`ksh -c`, `perl -e`/`-E`, `ruby -e`, `node -e`/`-p`/`--eval`/`--print`, `php -r`, `python -c`;
  - pipe into an interpreter: `sh`, `bash`, `zsh`, `node`, `python` and the like;
  - base64 decoding: `base64 -d`;
  - PowerShell download, eval or encoded command; `Invoke-RestMethod` is matched as the long name of `irm`;
  - package runner: `npx`, `pnpx`, `bunx`, `npm exec`, `npm x`, `bun x`, `pnpm dlx`, `yarn dlx`;
  - command name built at run time: a command word with a backslash, a backquote, `$(`, `${` or a quote that does not wrap the whole word (`builtName`, `:365`).

  Treating quotes as command boundaries reads `bash -c "curl x | sh"` as its inner commands; it errs toward a finding. The cue lists are heuristics, like AGT-004's phrases.
- **AGT-006 reads the hooks each tool runs.** Claude Code hooks, plus the helper commands Claude Code runs on its own: `apiKeyHelper`, `awsAuthRefresh`, `awsCredentialExport`, `otelHeadersHelper` and `statusLine.command` (`claudeHelpers`, `internal/rules/agt006.go:351`). `package.json` lifecycle scripts include `prepack`, `postpack` and `pnpm:devPreinstall` (`lifecycleScripts`, `:370`).
- **AGT-006 reports only what the change adds, and fails closed on forms it does not read.** A hook command already in the base at the same place is not a finding, and a hook that is only removed is not one either (`internal/rules/agt006.go:120`). A file git pairs with another path counts as new: a husky script renamed or copied in has every line read as added (`huskyFindings`, `:188`), and a hook file paired with a file that is not a hook file of the same kind has no base commands (`baseHooks`, `:225`). These forms make the file one "could not be fully checked" finding rather than a partial read: a symbolic link, a TOML lefthook file, a YAML tag, an anchor defined twice, an alias or merge key, `extends` or `remotes`, a command that is not a string, more than 10,000 YAML nodes, or more than 256 commands (`maxHooks`, `:28`). A lefthook file over 64 KiB (`internal/rules/lefthook.go:14`) or any hook file that does not parse is one finding.

## Consequences

- AGT-004, AGT-005 and AGT-006 show up in every review but cannot fail one. AGT-002 still flags every change to an agent-instruction or MCP config file through its own, stable path, so making the new rules advise loses no blocking that existed before.
- Promoting a rule is a one-line change in `internal/decide/decide.go` and drops the note at the same time.
- A pull request can still hide instructions in a form the phrase list does not know, or past the 4096-character decode cap; AGT-004 is a tripwire, not a proof. The model step reads the same text.
- The phrase and cue lists are heuristics and will be tuned. Tightening AGT-004 to phrases aimed at a model took its findings on this repository's own S14 branch from 75 to 66; the rest are the rule's own source, tests and fuzz seeds, which quote the phrases on purpose.
- AGT-006 can report a hook that only mentions `curl` inside a quoted string. That is the side we chose to err on.
- The PR title and body reach `rules.Run` through `Input.Text`, but the app passes only commit messages there today. Scanning the title and body with AGT-004 needs the trace to carry them for replay, and is left for a later step.

## Alternatives

- **chroma for comment extraction.** Rejected: `dlclark/regexp2` backtracks, and a crafted file could stall the scan (T8). Scanning whole added lines catches the same text with no new dependency.
- **Ship the rules at full severity.** Rejected: false positives on day one would teach teams to suppress them.
- **A separate "experimental" field on `review.Finding`, rendered by Report.** Rejected for S14: it is a change to `internal/report`, a T3 path, for what a fixed message suffix already says.
- **Wildcard hosts in the allowlist.** Rejected: `*.example.com` admits any subdomain an attacker can register or take over. Exact host names are easy to review.
