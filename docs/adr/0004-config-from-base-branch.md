# 4. Configuration comes from the base branch

- Status: Accepted
- Date: 2026-11-25

## Context

A repository tunes Cerberus with `.cerberus.yaml`: which severity fails a change, and later which rules and scanners run. A pull request can change any file in its head commit, this one included. If Cerberus read its config from the head, the simplest way to get a poisoned change merged would be to add `fail_on: none` in the same pull request (threat T5 in `docs/threat-model.md`).

The config file is also input an attacker can shape on the base branch through an earlier merged change, so the parser has to be strict and bounded like every other parser in Cerberus.

## Decision

- **Base branch only.** Cerberus reads `.cerberus.yaml` from the tree of the base commit, the tip of the branch the pull request targets. The head commit's copy is never read for configuration; it is only content to scan.
- **Missing means defaults.** A base tree without the file gets the defaults (`fail_on: high`). A directory named `.cerberus.yaml` holds no file at that path, so it also means defaults.
- **Fail closed on anything else.** A file that does not parse, a symlink or submodule in its place, or a failed tree read stops the scan with exit code 2. A broken config never falls back to defaults, because that would turn an error into a silent change of policy.
- **A strict parser.** `internal/config` accepts one YAML document whose top level is a mapping, with a required `version: 1`. It rejects unknown keys, duplicate keys, anchors and aliases, tags and directives, more than one document, and input over 64 KiB. Error messages name the problem and never quote the file.
- **Small schema first.** Version 1 holds only `version` and `fail_on` (`high`, `medium`, `low` or `none`). Further keys arrive with the features that use them; an unknown key is an error until then, so a typo cannot silently do nothing.
- **Precedence.** An explicit `--fail-on` flag wins over the config, and the config wins over the default. The flag is for the person running the CLI; the Action passes no flag, so in CI the base branch decides. The trace records the value that was used.
- **YAML library.** `github.com/goccy/go-yaml` v1.19.2, which adds no further modules (`go mod graph` shows only its Go version). Cerberus uses its parser and walks the syntax tree itself rather than decoding into a struct, so every check above is ours and no error quotes the file. Its own duplicate-key error quotes the source, so the parser is told to allow duplicates and Parse reports them by line.
- **Changing the config is a finding.** A pull request that edits `.cerberus.yaml` will raise AGT-008 (S15), so the change needs CODEOWNER review before it takes effect on later pull requests.

## The workflow limit (D1)

Reading config from the base branch does not protect the workflow file. On `pull_request`, GitHub runs the workflow definition from the PR head, so a pull request from a branch of the same repository can edit or delete the Cerberus workflow, and that run does what the edited file says. Fork PRs can edit it the same way.

Cerberus cannot close this from inside the run it no longer controls. The supported fix is a repository or organization ruleset that requires the Cerberus workflow: GitHub then runs the workflow from the ruleset's configured source and ignores the PR's edited copy. The threat model states the limit, and the install guide will document the ruleset (S18). A repository without such a ruleset relies on code review of workflow changes, which AGT-008 and zizmor point at.

## Consequences

- A pull request cannot change the policy that judges it. A change to `.cerberus.yaml` applies from the next pull request after it merges.
- Tightening the policy in a pull request also has no effect until merge. That is the cost of the rule, and it is accepted.
- A typo or an unsupported key in the base config fails every scan until it is fixed. This is loud on purpose.
- The YAML library is a new dependency in the Analyze job. It holds no secret there, and the file it reads is size-capped.
- The CLI with `--fail-on` can override the base config. That is a local choice of the person running it and does not affect CI.

## Alternatives

- **Read from the head, warn when it changed.** A warning does not stop a merge. Rejected.
- **Read from the merge base.** The merge base can be older than the base tip, so a policy tightened on the base branch would not yet apply. Rejected in favour of the base tip, which is also where CODEOWNERS is read.
- **gopkg.in/yaml.v3.** Its repository is archived. Rejected.
- **JSON or TOML.** YAML is what GitHub-native tools use and what users expect beside their workflows. The strict parser removes the YAML features that make it risky (anchors, aliases, several documents).
