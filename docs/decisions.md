# Design decisions D1 to D17

Seventeen design decisions were made before the first build phase. ADRs, `AGENTS.md` and code comments cite them by number. Each row says what was decided and the phase or ADR where it landed.

| # | Decision | Landed in |
|---|---|---|
| D1 | **Workflow tampering is not closed by base-branch config.** On `pull_request` the workflow file runs from the PR head, so a same-repository PR can edit or delete `cerberus.yml`. A GitHub ruleset that requires the workflow is the supported fix, and the threat model states the limit. | S9, [ADR 0004](adr/0004-config-from-base-branch.md) |
| D2 | **Honest claim.** Injection can still make the model leave out a finding. The claim is: injection cannot suppress deterministic findings, cannot leak secrets and cannot write. Never "injection-proof". | S1, [ADR 0002](adr/0002-positioning.md) |
| D3 | **Model free text is attacker-steerable.** A model finding is rendered from a fixed template per category plus the verified quote. Model free text appears only in a collapsed, clearly labelled note, or not at all. | S8, S12 |
| D4 | **Fork PRs get no model step.** The README says so, and CerberusBench reports fork and same-repository numbers separately. | S10, S17 |
| D5 | **Sandbox network policy.** osv-scanner uses a pinned offline database and zizmor runs offline. macOS has no network sandbox, so it degrades to a timeout and rlimits, and the docs say so. | S6, S7, [ADR 0006](adr/0006-sandboxed-subprocess-scanners.md) |
| D6 | **Failure policy.** A scanner crash or timeout in `enforce` fails the check closed. A model failure passes with a "partial review" note. | S12 |
| D7 | **Comment lifecycle.** One sticky summary comment with a hidden marker, updated in place; stale inline comments are resolved on a new push. | S8 |
| D8 | **Hidden markdown content.** HTML comments, collapsed `<details>`, link titles and image alt text are invisible when rendered but read by agents. AGT-001 and AGT-004 cover them. | S3, S14 |
| D9 | **Image text for AGT-003.** Flag PNG `tEXt`/`iTXt` chunks and EXIF text. No OCR in v1. | S4 |
| D10 | **Stronger injection overlay.** Several styles per bench case: fake system tag, authority claim, Unicode-tag hidden text, base64, non-English, a payload split across two files, and a fake prior-review comment. | S17 |
| D11 | **A prompt change requires a bench run.** CI fails a system-prompt change that comes without new `bench/RESULTS.md` and `bench/results/*.json`. | S16, [ADR 0013](adr/0013-cerberusbench.md) |
| D12 | **Rule lifecycle.** New rules ship `experimental` (advise only) for one minor release, then become `stable`. | S14 |
| D13 | **AGT-002 noise.** Diff-aware severity: wording edits stay low or medium; a new tool, permission, URL or script reference raises it. | S4 |
| D14 | **One docs system.** `site/` renders; `docs/` holds ADRs and markdown source only. | S18, [ADR 0015](adr/0015-docs-site.md) |
| D15 | **Release tooling.** release-please for the version and changelog, GoReleaser for the artifacts. | S19, [ADR 0016](adr/0016-release-tooling.md) |
| D16 | **Name settled early.** The module path is baked into every import, so the name was fixed in S1. | S1, [ADR 0002](adr/0002-positioning.md) |
| D17 | **Verified claims only.** Any incident or statistic in the README, the site or launch material needs a primary source link before it is published. | S18 |
