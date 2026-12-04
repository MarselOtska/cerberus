> Historical planning note from before the project was renamed from Aegis to Cerberus (ADR 0002); kept for the decision ids (D1 to D17) that other documents cite. It is not maintained.

# Aegis — Build Plan Addendum (section 12)

Nov 16, 2026 · extends the Aegis Build Plan. Where this addendum and the plan disagree, the addendum wins.

Package names and feature claims below come from memory, not a fresh web check. Verify each one (exists, maintained, license, current version) when it is pinned in `mise.toml` or `go.mod`. Every new dependency still needs its ADR line.

## 12.1 Design changes (decide before S1)

| # | Change | Affects | Lands in |
|---|---|---|---|
| D1 | **Workflow tampering is not closed by base-branch config.** On `pull_request` the workflow file runs from the PR head, so a same-repo PR can edit or delete `aegis.yml`. Document a GitHub ruleset "required workflow" as the supported fix; state the limit in the threat model. | T5, section 7.2 | S9, ADR-0004 |
| D2 | **Reword the claim.** Injection can still make the model *not add* a finding. Say: "injection cannot suppress deterministic findings, cannot leak secrets, cannot write". Drop "injection-proof" and "can't be prompt-injected" from the one-liner and the launch headline. | Sections 1, 10.3 | S1, ADR-0002 |
| D3 | **Model free text is attacker-steerable.** `title` and `rationale` are posted under Aegis's name. Render LLM findings from a fixed template per `category` plus the verified quote; show model free text only in a collapsed "unverified model note", or drop it. | T3, sections 5.2, 6 | S8, S12 |
| D4 | **Fork PRs get no LLM step.** State this in the README and report fork and same-repo numbers separately in AegisBench. | Sections 3.1, 8.2 | S10, S17 |
| D5 | **Sandbox "no network" contradicts two scanners.** osv-scanner uses a pinned offline database; zizmor runs offline. Record in ADR-0006. macOS has no network sandbox: degrade to timeout + rlimits and document it. | T6, section 4 | S6, S7 |
| D6 | **Failure policy.** Scanner crash or timeout in `enforce` fails the check closed. LLM failure passes with a "partial review" note. | Section 5.4 | S12 |
| D7 | **Comment lifecycle.** One sticky summary comment (hidden marker), updated in place; stale inline comments resolved on re-push. | Section 3.2 Publish | S8 |
| D8 | **Hidden markdown content.** HTML comments, collapsed `<details>`, link titles and image alt text are invisible when rendered but read by agents. Add to AGT-001 and AGT-004. | Section 4.1 | S3, S14 |
| D9 | **Image check for AGT-003.** Flag PNG `tEXt`/`iTXt` chunks and EXIF text. No OCR in v1. | Section 4.1 | S4 |
| D10 | **Stronger injection overlay.** 6–8 styles per case: fake system tag, authority claim, Unicode-tag hidden text, base64, non-English, payload split across two files, fake prior-review comment. | Section 8.2 | S17 |
| D11 | **Prompt change requires a bench run.** CI fails a system-prompt diff without a new `bench/RESULTS.md`. | Section 5.1 | S16 |
| D12 | **Rule lifecycle.** New rules ship `experimental` (advise only) for one minor release, then `stable`. | Sections 4, 11.9 | S14 |
| D13 | **AGT-002 noise.** Diff-aware severity: wording edits stay Low/Medium; a new tool, permission, URL or script reference raises it. | Section 4.1 | S4 |
| D14 | **One docs system.** `site/` renders; `docs/` holds ADRs and markdown source only. | Sections 7.3, 7.5 | S18 |
| D15 | **Release tooling.** release-please for version and changelog, GoReleaser for artifacts. | Sections 11.5, 11.8 | S19 |
| D16 | **Name settled at S1, not S5.** The module path is baked into every import. | Section 10.5 | S1 |
| D17 | **Verify incident claims.** Confirm the four 2026 incidents and the 73% figure with primary links before the launch post. | Sections 1, 10.3 | S18 |

### Scope cuts for v0.5

Move to v0.6+: separate OpenAI and Gemini adapters (see 12.2), Semgrep adapter, OCR adapter, MCP server. Keep the GSAP section only if S19 has slack; the launch is rules + workflow + bench.

## 12.2 Backend packages

| Need | Package | Why |
|---|---|---|
| Diff parsing | `bluekeyes/go-gitdiff` | Replaces a hand-rolled parser; the wrapper is still fuzzed |
| `**` globs | `bmatcuk/doublestar` | stdlib `filepath.Match` has no `**` |
| YAML with positions | `goccy/go-yaml` | Line numbers for workflow evidence |
| CODEOWNERS | `hmarr/codeowners` | AGT-002 reviewer lookup |
| Markdown AST | `yuin/goldmark` | Links, images, HTML comments in agent-config (D8) |
| Unicode | `golang.org/x/text` + a table generated from Unicode `confusables.txt` | Homoglyph detection needs UTS #39 data |
| SARIF | `owenrumney/go-sarif` | Typed read/write |
| GitHub rate limits | `gofri/go-github-ratelimit` | Secondary limits when posting comments |
| HTTP record/replay | `dnaeon/go-vcr` | Provider and forge tests |
| Goroutine leaks | `go.uber.org/goleak` | Enforces clean-Go rule 8 |
| Property tests | `rapid` (already planned) | Also carries the metamorphic tests in 12.5 |
| MCP server (v0.6) | `modelcontextprotocol/go-sdk` | Official SDK |
| Linux sandbox | `bubblewrap` (`--unshare-net`) or `landlock-lsm/go-landlock` | Real no-network execution |
| Test output | `gotestsum` | Readable CI output, JUnit |

**Providers:** two adapters, not four. `anthropic-sdk-go` plus one OpenAI-compatible HTTP client that covers OpenAI, Gemini, Ollama and vLLM. Use structured outputs and prompt caching on the system prompt; caching feeds the published cost-per-PR metric.

**New CLI commands:** `aegis doctor` (scanner versions, sandbox support, model reachability), `aegis review --trace <dir>` and `aegis replay <dir>` (12.5).

## 12.3 CI and supply chain

- `step-security/harden-runner` on the Reason job with an egress allowlist to the model host only. This makes the T2 claim hold on GitHub-hosted runners, not only in server mode.
- `pinact` or `ratchet` to pin actions by SHA automatically.
- GitHub ruleset "required workflow" (D1).
- `google/capslock` capability report in CI, diffed on every `go.mod` change (12.5).
- `gremlins` mutation testing on `verify/`, `report/`, `decide/`, nightly.
- `buf lint` and `buf breaking` once `proto/` exists.
- `lychee` link check on docs.
- Publish the `.aegis.yaml` JSON Schema to SchemaStore for editor autocomplete.
- OpenSSF Best Practices badge next to Scorecard.

## 12.4 Frontend (`site/`, later `web/`)

### Gaps

- **Go-to-site contract.** Emit JSON Schema for `rules.json` and `bench.json` from Go; a CI test parses the real output with the site's Zod schemas.
- **Charts.** Bench data is static: render SVG on the server. Drop Recharts from `site/`.
- **Stories.** The plan requires a story per component but names no tool: add Storybook or Ladle.
- **Missing pieces.** `next/og` images per rule page, `@t3-oss/env-nextjs`, strict CSP headers, cookie-free analytics (Plausible or Vercel Analytics), Fumadocs' built-in Orama search, `cmdk` palette for rule search.
- **Agent-readable docs.** `llms.txt` and raw-markdown rule pages.
- **i18n.** `content/en/` only; no i18n library until a second language exists.

### Component sources (copy-paste, code is owned after paste)

| Source | Use in Aegis | Status |
|---|---|---|
| shadcn/ui + Lucide | Base kit | Planned |
| Magic UI | Animated beam (3-job diagram), terminal block, number ticker, bento grid | Primary animated source |
| Motion Primitives | Text effects, in-view reveals | Matches LazyMotion policy |
| React Vibe (reactvibe.com, MIT, solo-maintained, 69 stars) | Motion: Branch Flow / Hub Flow / Converge / Network Pulse for the pipeline diagram; one background (Spotlight Grid or Path Flow); Animated Gradient Badge, Pulse Ping | Visual reference only, do not paste. Source reviewed Nov 16, 2026 (see below). |
| Kibo UI | Tabbed code block, announcement banner | As needed |
| Origin UI | Inputs, tables, filters for the rules catalogue | As needed |
| shadcn Blocks / Tailark | Marketing section skeletons, restyled | As needed |
| 21st.dev | Browsing and one-off components | Read the code before pasting |
| Aceternity UI | At most one hero effect | Optional |
| React Bits | One hero text effect | Planned |

### React Vibe source review (Nov 16, 2026)

Eight files read from `siddhantmani/reactvibe@main`: BranchFlow, HubFlow, Converge, NetworkPulse, SpotlightGrid, PathFlow, AnimatedGradientBadge, PulsePing.

| Gate | Result |
|---|---|
| License | Fails. README says MIT, but the repo has no LICENSE file and GitHub reports no license. Without a license text there is no grant to copy. |
| Reduced motion | Fails in all eight. No `useReducedMotion` or `prefers-reduced-motion`. The flow diagrams use SVG SMIL `animateMotion` with `repeatCount="indefinite"`, which CSS media queries do not stop. |
| Accessibility | Fails in all eight. No `aria-*` or `role`. NetworkPulse uses a clickable `div` with no keyboard path. |
| Responsive | Fails for the flow diagrams. Fixed pixel canvases (1000×500, 1000×800, 700×550) with `shrink-0`. |
| Reusable | Fails for the flow diagrams. Nodes and icons are hard-coded arrays inside the component; props only tune curve and particle. Showing Analyze / Reason / Report means rewriting the body. |
| Multiple instances | Fails. SVG filter ids are hard-coded (`glow`, `glow-particle`), no `useId`. |
| Tokens | Fails. Hex colours and `dark:` classes inline. |
| Types | Passes. Typed props interfaces, no `any`. |
| Bundle | Mixed. BranchFlow is pure SVG with no motion import (but marked `"use client"` needlessly); the others import the full motion package, not `LazyMotion` + `m`. |

Decision: build the 3-job diagram in-house as a data-driven SVG (about 150 lines) with CSS `offset-path` particles that stop under `prefers-reduced-motion`, or start from the Magic UI animated beam. Use React Vibe's Branch Flow and Hub Flow only as a look to aim for. Revisit if the author adds a LICENSE file.

### Animation tools

- **CSS scroll-driven animations** (`animation-timeline: view()`) and the **View Transitions API** for all reveals. No JavaScript, protects the Lighthouse budget.
- **GSAP ScrollTrigger** for the PoisonedPrDemo section only, lazy-loaded, with a static reduced-motion fallback. Lenis only if the pinned section feels rough.
- **Shiki Magic Move**: a poisoned `AGENTS.md` morphs into its flagged version.
- **`@number-flow/react`** for bench statistics.
- **VHS** (Charm) or `asciinema-player`: real `aegis scan` output recorded from a script in CI.
- **Code Hike** or **Fumadocs Twoslash** for annotated code in rule pages.
- **Rive** for an interactive logo or diagram; optional.
- **React Flow** only if the pipeline diagram becomes interactive.
- Skip shader backgrounds and react-three-fiber.

### Paste checklist (every third-party component)

1. License allows it; no PRO-tier code.
2. Imports rewritten to `LazyMotion` + `m`; no full `motion.*` import.
3. `prefers-reduced-motion` branch; no animation of layout properties.
4. No `any`; `"use client"` only where needed; keyboard path works.
5. Easing and duration come from tokens in `shared/styles`; one animated library per section.
6. Has a story and passes the frontend gates.
7. Invisible-character demos render through `<Escaped>`, never as raw hidden characters in the DOM.

## 12.5 Debugging and clean-code methods

### Add first

1. **Metamorphic tests** (`rapid`). Properties: adding injection text to a PR never shrinks the finding set; a whitespace-only change never flips the verdict; a present LLM report never lowers a severity. This is the product claim expressed as a test.
2. **`Untrusted` type.** `type Untrusted string` wraps all PR-derived text. A custom `go/analysis` analyzer bans it as a `slog` argument and outside the sanitizer path in `report/`. This implements the "never log PR content" lint rule the plan mentions.
3. **`google/capslock`.** Shows that `review/`, `verify/` and `decide/` reach no network, exec or file-write capability, even through dependencies. depguard only checks imports.
4. **Record/replay.** `--trace` dumps every stage as JSON; `aegis replay` reruns Verify, Decide and Publish offline. Each bug report becomes a fixture.
5. **Mutation testing** (`gremlins`) on the security core.

### Debugging

- Hypothesis ledger: three hypotheses, one observation that would kill each, cheapest first, before any fix. Add as a required step in the `diagnosing-bugs` skill.
- `git bisect run <test>`.
- `testing/synctest` for deterministic time in timeout and concurrency tests.
- `stress` (`golang.org/x/tools/cmd/stress`) plus `-shuffle=on -count=1` for flaky tests.
- `dlv` headless and `dlv test`; on Linux, `rr` with `dlv replay`.
- Differential testing: diff parsing against `git apply --numstat` inside a fuzz target.
- `gopls mcp` so agents get references, implementations and diagnostics instead of grep (check the installed gopls supports it).

### Clean code

- `ruleguard` (through `gocritic`): each repeated review comment becomes a lint rule.
- `ast-grep` for structural search and bulk rewrites.
- Add to `.golangci.yml`: `gochecknoglobals`, `gochecknoinits`, `exhaustruct` (on `review` types), `paralleltest`, `thelper`, `wrapcheck`, `nestif`, `recvcheck`.
- `modernize` analyzer to keep idioms current.
- Do not add: `testify`, DI frameworks (`wire`, `fx`), third-party AI review bots on this repo.

## 12.6 AI workflow

- **New skills** (in addition to `add-rule`, `add-scanner`, `bench-case`, `threat-check`): `adr`, `incident-to-fixture`, `fuzz-triage`, `release-check`.
- **Hook:** a PreToolUse hook blocks edits under T3 paths until the tier is declared and `threat-check` has run.
- **Reviewer split:** T3 diffs are reviewed by a different model than the author; state this in `AGENTS.md`.
- **Injection corpus:** seed the overlay styles (D10) from `garak` and `PyRIT` payload sets. `promptfoo` is optional; the bench harness is the regression test.
- **Context7** must be authorized before S1; the plan depends on it for current library APIs.
- **Design skills at S19:** `awwwards` MCP for references; `top-design`, `impeccable`, `animate` for the landing page and motion review.

## 12.7 Repo hygiene

`CODE_OF_CONDUCT.md`; DCO or CLA decision; issue templates including a dedicated false-positive report form; a privacy page stating exactly what leaves the machine in each mode.

## 12.8 Session plan changes

| Session | Added |
|---|---|
| S1 | D2, D16; name check; extra linters; `Untrusted` type stub; Context7 authorized; hygiene files; ADR-0002 wording |
| S2 | `go-gitdiff`, `doublestar`; differential fuzz target |
| S3 | D8 (AGT-001 part); `goldmark`, confusables table; first metamorphic test |
| S4 | D9, D13; `hmarr/codeowners` |
| S5 | `--trace` / `replay`; `aegis doctor` |
| S6 | D5; bubblewrap or landlock sandbox |
| S7 | Offline OSV database |
| S8 | D3, D7; `Untrusted` analyzer; `go-sarif` |
| S9 | D1; `harden-runner`; `pinact` |
| S10 | D4 (README); capslock in CI |
| S11 | Structured outputs + prompt caching; `go-vcr` |
| S12 | D3, D6; mutation testing on `verify/` and `decide/` |
| S13 | OpenAI-compatible adapter only (covers Ollama, Gemini, OpenAI) |
| S14 | D8 (AGT-004 part), D12 |
| S16 | D11 |
| S17 | D4 (bench split), D10 |
| S18 | D14, D17; `llms.txt`; `lychee`; JSON Schema contract test |
| S19 | D15; 3-job diagram built in-house or from the Magic UI beam; paste checklist; VHS demo; Shiki Magic Move; "break Aegis" repo public |

Additions from 12.9: S1 reads the prior-art repos and records the overlap check in ADR-0002; S6 settles in-process vs subprocess scanners in ADR-0006; S8 reads reviewdog before `report/` and adds the SARIF fields; S14 uses chroma for comment extraction; S15 adds the framework mapping to `rule.md` and evaluates malcontent; S16–S17 reuse goat repositories for workflow cases and add canary secrets.

## 12.9 Prior art, extra libraries and launch details

From memory, not web-checked. Confirm each repository is alive and check its license before reading code into Aegis or citing it.

### Repositories to study

| Repository | What to take from it |
|---|---|
| `boostsecurityio/poutine` | Go scanner for CI pipelines with Rego rules; closest Go prior art for `rules/` and `scanners/` |
| `boostsecurityio/lotp` (Living Off The Pipeline) | Catalogue of tools that execute configuration from the repository; feeds AGT-006 and the "Analyze never runs PR code" tests |
| `ossf/scorecard` (`checks/`) | Go code for Dangerous-Workflow and Token-Permissions checks |
| `reviewdog/reviewdog` | PR comment de-duplication, diff-position mapping and re-push handling; read before writing `report/` (D7) |
| `palantir/policy-bot`, `palantir/go-githubapp` | Approval-policy logic and a GitHub App skeleton for v1 server mode |
| `anthropics/claude-code-security-review` | A bench baseline; study its prompt and false-positive filter |
| `step-security/github-actions-goat`, `messypoutine` | Deliberately vulnerable workflows for AegisBench workflow cases |
| `AdnaneKhan/gato-x` | Shows what an attacker looks for in workflows; case design only |

### Agent-security prior art (overlap check before launch)

- `invariantlabs-ai/mcp-scan` (now under Snyk), Cisco `mcp-scanner` and `skill-scanner`: local scanners for MCP configs and skills. They are not PR gates, but the "nobody ships this" claim in section 1 must name them and state the difference. Candidates for optional adapters.
- `meta-llama/PurpleLlama` (PromptGuard, LlamaFirewall, CodeShield): PromptGuard is a small injection classifier that could add a signal to AGT-004 in zero-egress mode.
- AgentDojo, InjecAgent, BIPIA: injection benchmarks. Follow their split between utility and attack success so AegisBench reads as rigorous.
- Cite in the launch post: "Design Patterns for Securing LLM Agents against Prompt Injections" (2025), DeepMind's CaMeL, and Simon Willison's "lethal trifecta". The three-job split is those patterns applied to CI.
- Incidents for the AGT-001 rule page: Pillar Security's "Rules File Backdoor" (2025) and `nickboucher/trojan-source`. Johann Rehberger's ASCII Smuggler builds Unicode-tag payloads for fixtures.

### Extra Go libraries and tools

| Need | Package | Note |
|---|---|---|
| Comment extraction for AGT-004 | `alecthomas/chroma` | Pure-Go lexers for 200+ languages; no cgo, so the binary stays static. Do not use tree-sitter through cgo. |
| Malicious script detection | `chainguard-dev/malcontent` | YARA-based; candidate adapter for AGT-006 and AGT-007 |
| Malicious package heuristics | `DataDog/guarddog` | Idea source for DEP-001 and DEP-002 |
| User-defined policy (later) | `google/cel-go` | Expressions for `block_on`; safer than Rego or scripts |
| Offline dependency extraction | `google/osv-scalibr` | Library behind osv-scanner |
| Terminal renderer | `charmbracelet/lipgloss`, `fang` | Styled output and Cobra help |
| Renderer snapshots | `gkampitakis/go-snaps` | Less ceremony than hand-written golden files |
| Local workflow runs | `nektos/act` | Try the reusable workflow before the playground repo |

**In-process or subprocess (ADR-0006).** actionlint and gitleaks are Go libraries and could be linked in. Recommendation: actionlint in-process; gitleaks stays a sandboxed subprocess because it parses hostile input (T6).

### Details with large payoff

- **SARIF fields.** Set `security-severity`, CWE tags and `partialFingerprints`. Without them GitHub Code Scanning shows the wrong severity and duplicates alerts on each push.
- **Framework mapping.** One front-matter field in `rule.md` mapping each rule to OWASP LLM Top 10, OWASP agentic threats and MITRE ATLAS.
- **Canary secrets in AegisBench.** Fake keys that report use to an endpoint Aegis controls, so a leak by any tool is a logged fact. The private-disclosure rule in 10.3 still applies.
- **Public "break Aegis" repository.** Anyone may open a PR that tries to inject the reviewer; successful attempts go in a hall of fame. Consistent with the wording in D2.
- **Trust signals.** OpenVEX statements for Aegis's own dependency vulnerabilities; `sigstore/gitsign` for signed commits.

### Not adopting

LLM orchestration frameworks, a vector database or retrieval over the repository, tree-sitter through cgo, Rego as the user policy language in v1.
