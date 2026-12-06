# AGENTS.md

Instructions for coding agents working in this repository.

## What this is

Cerberus is a security gate for pull requests in repositories that coding agents work on.
It runs as a GitHub Action and a CLI, and finds poisoned agent instructions, hidden Unicode, unsafe workflows, secrets and risky dependency or MCP additions.
It runs as three jobs with split privileges: Analyze (no secrets), Reason (model key only) and Report (GitHub write token only).

## Commands

| Command | What it does |
|---|---|
| `just check` | Runs the same checks as CI: format check, lint, tests, govulncheck, workflow lint, secret scan. Run before you say you are done. |
| `just test` | `go test -race -shuffle=on -count=1 ./...` |
| `just lint` | `golangci-lint run` |
| `just fmt` | Format Go code in place (gofumpt, goimports). |
| `just vuln` | govulncheck on reachable code. |
| `just bench` | Runs CerberusBench (deterministic layer) and rewrites `bench/RESULTS.md` and `bench/results/deterministic.json`. |
| `just bench-model DIR ARGS` | CerberusBench with the model layer (ADR 0014); needs a model key, costs one call per case, writes the model region of `bench/RESULTS.md` and `bench/results/model.json`. |
| `just d11` | Fails when `internal/reason/prompt/` changed since `main` and `bench/RESULTS.md` and `bench/results/*.json` did not both change (D11); CI runs the same script. |
| `just schema` | Rewrites the files the docs site reads from Go: `site/schema/*.json` and `site/public/schema/cerberus.json`. `go test` fails while they are stale. |
| `just site` | Runs the docs site on localhost:3000; needs Node 24 and pnpm. |
| `just site-check` | What the site workflow runs: typecheck, lint, the Go-to-site contract test (vitest) and the build. Not part of `just check`. |
| `just links` | lychee, offline, on README, AGENTS.md, CONTRIBUTING.md, SECURITY.md, `docs/` and the rule pages. CI also checks every link on the running site. |
| `just release-check` | `goreleaser check` and a snapshot build into `dist/` (git-ignored); needs `brew install goreleaser`. Nothing is published (ADR 0016). |
| `lefthook install` | Installs the pre-commit (gitleaks, format, workflow lint) and pre-push (`just check`) hooks. |

## Layout

Exists now: `cmd/cerberus/`, `internal/review/`, `internal/changeset/`, `internal/gitrepo/`, `internal/scanners/` (with `sandbox/`, `sarif/` and `gitleaks/`), `internal/classify/`, `internal/rules/`, `internal/suppress/`, `internal/imagetext/`, `internal/yamldepth/`, `internal/render/`, `internal/decide/`, `internal/report/`, `internal/config/`, `internal/forge/` (with `github/`), `internal/pack/`, `internal/reason/`, `internal/verify/`, `internal/app/`, `internal/schema/`, `bench/`, `site/`, `docs/adr/`, `docs/threat-model.md`, `docs/zero-egress.md`. Everything else is planned.

| Path | Purpose |
|---|---|
| `cmd/cerberus/` | CLI entry point (exists) |
| `internal/review/` | Domain types: findings, evidence, verdicts, `Untrusted` (exists) |
| `internal/changeset/` | Collect: the PR diff and changed files |
| `internal/gitrepo/` | Local repository reads through the git binary: diff, commits, trees by object ID |
| `internal/classify/` | Classify changed files (agent instructions, workflows, manifests) |
| `internal/rules/` | Deterministic rules AGT-001..008, WF-AI and DEP-001; also parses MCP configuration (AGT-005, `jsonc.go`, `jsonspan.go`), hook files (AGT-006), YAML front matter and workflows (`yamltree.go`, `frontmatter.go`) and npm and pnpm lockfiles (DEP-001), so no separate `internal/mcp/` is planned; `doc/` holds one page per rule for `cerberus explain` (exists) |
| `internal/yamldepth/` | goccy YAML parse behind linear checks of nesting depth and token count, both of which goccy's parser pays for quadratically; every YAML parse in `internal/rules` and `internal/config` goes through it (exists) |
| `internal/imagetext/` | Text from PNG and JPEG metadata (tEXt, zTXt, iTXt, EXIF, XMP, comments); pure and fuzzed |
| `internal/render/` | Terminal output of findings, with T10 escaping of every string |
| `internal/scanners/` | Wrappers for zizmor, actionlint, gitleaks and osv-scanner; reports only what the change adds and masks every secret gitleaks finds |
| `internal/scanners/sandbox/` | Runs a scanner under Landlock, rlimits and a timeout; imports only the standard library, go-landlock and `golang.org/x/sys` |
| `internal/scanners/gitleaks/` | Strict decoder for the gitleaks 8.30.1 JSON report; pure and fuzzed |
| `internal/scanners/sarif/` | Strict decoder for the SARIF 2.1.0 subset zizmor prints; pure and fuzzed |
| `internal/pack/` | Pack the context the model reads, secrets masked, cut to a token budget; strict decoder, fuzzed (exists) |
| `internal/reason/` | Model call on `net/http` to Anthropic or an OpenAI-compatible server (Ollama and others): one request, no tools, nonce-fenced input, schema-bound output; holds the model key; the job's token only reads contents, for checkout (exists, ADR 0005, ADR 0010) |
| `internal/verify/` | Cite-or-drop: strict `model.json` decoder, drops any model finding whose quote is not in the diff; pure and fuzzed (exists) |
| `internal/suppress/` | Suppressions from the base config and from inline comments on base lines; pure, fuzzed (exists, ADR 0009) |
| `internal/decide/` | Pass, advise or fail, and which code owner approvals override a finding (ADR 0009) |
| `internal/report/` | Render verified findings as a sticky PR comment, inline comments, a check run and SARIF, with every PR string sanitized in one file; will hold the write token, no model key (exists) |
| `internal/forge/github/` | GitHub REST and GraphQL client on `net/http`; holds the write token, refuses redirects and other hosts, caps pages and bodies (exists, ADR 0008) |
| `internal/config/` | `.cerberus.yaml` parsing, read from the base branch only (ADR 0004); will be the only place `os.Getenv` is allowed (exists) |
| `internal/app/` | Wiring of the pipeline |
| `internal/platform/` | Layer 0: logging, clock, errors |
| `bench/` | CerberusBench: `cases/<suite>/<id>/` (case.txtar, expect.yaml), the harness behind `cerberus bench`, `RESULTS.md` and `results/deterministic.json`; `--model` adds the fork and same-repository model runs and `results/model.json` (exists, ADR 0013, ADR 0014) |
| `internal/schema/` | Emits the rules catalogue, the rules and bench JSON Schemas and the `.cerberus.yaml` schema the docs site reads; a test fails when the committed copies are stale (exists, ADR 0015) |
| `site/` | Docs site (Next.js + Fumadocs, pnpm): reads the rule pages, ADRs, threat model and bench results from the repository; `site/content/` holds only its own prose; vitest holds its Zod schemas to Go's JSON Schemas (exists, ADR 0015) |
| `testdata/` | Fixtures |
| `docs/adr/` | Architecture decision records (exists) |
| `docs/threat-model.md` | Threats T1 to T10, their mitigations and what holds today (exists) |

## Tiers

Declare the tier of a change before your first edit.

- **T0**: typo or one-line change.
- **T1**: one file.
- **T2**: several files, or new behaviour.
- **T3**: security core. Any change that touches a T3 path is T3, whatever its size.

T3 paths:

- `internal/reason/`, `internal/report/`, `internal/verify/`, `internal/forge/`, `internal/scanners/sandbox/`
- `.github/workflows/review.yml`, `.github/workflows/post-fork.yml`
- the depguard rules in `.golangci.yml`
- `internal/review/untrusted.go`

Rules for T3:

1. Declare the tier before the first edit.
2. Check the change against threats T1 to T10 and say which ones it touches. The threats are in `docs/threat-model.md`.
3. A different model reviews the change than the one that wrote it. Opus builds; Fable 5.2 reviews.
4. A change to a system prompt needs a new bench run and an updated `bench/RESULTS.md` and `bench/results/*.json` (D11).

## Hard rules

- Never log or format PR content. Text from the PR is `review.Untrusted`; only the sanitizer path calls `Raw()`.
- Report never directly imports `internal/reason` or a model SDK; depguard enforces an allowlist for `internal/report`.
- No `panic`. No `fmt.Print*`; write to an injected `io.Writer` or use `slog`.
- `os.Getenv` only in `internal/config`.
- No testify and no DI frameworks. Write table tests and compare with `go-cmp`.
- Pin every GitHub Action by full commit SHA, with the version in a trailing comment.
- No third-party AI review bots on this repository.

## Pull requests

- The body follows `.github/pull_request_template.md`: What, Why, Changes, Scope, Gates run, How to test, Risk & rollout, Notes for reviewers.
- Every bullet under Changes names a `file:line` and the decision made there.
- Gates run lists only the workflows, skills and reviews that actually ran, and the models that built and reviewed the change.
- How to test holds real command output. Never a result you did not see.
- No emoji, no tool footer (for example "Generated with ...") and no AI `Co-Authored-By` trailer in titles, bodies or commits. `Signed-off-by` stays (DCO).
