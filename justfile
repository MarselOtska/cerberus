# Run `just` to list recipes. `just check` runs the same checks as CI.

default:
    @just --list

# Format Go code in place.
fmt:
    golangci-lint fmt

# Fail if any file is not formatted.
fmt-check:
    golangci-lint fmt --diff

lint:
    golangci-lint run

test:
    go test -race -shuffle=on -count=1 ./...

# Windows has its own file open (ADR 0016); vet builds it and its tests.
windows:
    GOOS=windows GOARCH=amd64 go vet ./...
    GOOS=windows GOARCH=arm64 go vet ./...

# Known vulnerabilities reachable from our code.
vuln:
    go run golang.org/x/vuln/cmd/govulncheck@v1.9.0 ./...

# Capabilities of the packages that must stay pure computation (T7).
caps:
    sh scripts/capslock-check.sh

# Lint the GitHub workflows.
workflows:
    actionlint
    zizmor --offline .github/workflows
    go run github.com/suzuki-shunsuke/pinact/v3/cmd/pinact@v3.10.1 run --check

# Secrets in the working tree.
secrets:
    gitleaks dir . --redact --no-banner

# Mutation testing of the cite-or-drop and verdict code (gremlins, Apache-2.0).
# Each threshold sits just under the efficacy measured in S12: verify 91.6%,
# decide 87.5% (its two live mutants are equivalent). One worker, because
# parallel workers time out on a busy machine and those mutants count for
# nothing. About 95 seconds, so not part of check; mutation.yml runs it nightly.
mutate:
    go run github.com/go-gremlins/gremlins/cmd/gremlins@v0.6.0 unleash --workers 1 --timeout-coefficient 10 --threshold-efficacy 90 ./internal/verify
    go run github.com/go-gremlins/gremlins/cmd/gremlins@v0.6.0 unleash --workers 1 --timeout-coefficient 10 --threshold-efficacy 85 ./internal/decide
    go run github.com/go-gremlins/gremlins/cmd/gremlins@v0.6.0 unleash --workers 1 --timeout-coefficient 10 --threshold-efficacy 90 ./internal/suppress

# D11: fail when the system prompt changed since BASE and bench/RESULTS.md and bench/results/*.json did not.
d11 base="main":
    sh scripts/d11-check.sh {{base}} HEAD

# CerberusBench over bench/cases, deterministic layer only; rewrites the results.
# Without an OSV database (`just bench DIR`, laid out as CI downloads it) a case that
# expects an osv/ rule is "scanner not run" and the run exits 1.
bench osv_db="":
    go run ./cmd/cerberus bench --json bench/results/deterministic.json --md bench/RESULTS.md {{ if osv_db != "" { "--osv-db " + osv_db } else { "" } }}

# CerberusBench with the model layer (ADR 0014). It sends one model call per case and
# reads ANTHROPIC_API_KEY, or OPENAI_API_KEY for an OpenAI-compatible server, e.g.
# `just bench-model DIR --provider openai --base-url URL --model-name qwen-plus`.
bench-model osv_db *args:
    go run ./cmd/cerberus bench --osv-db {{osv_db}} --model --json bench/results/model.json --md bench/RESULTS.md {{args}}

# Rewrite the files the docs site reads from Go (ADR 0015): the rules
# catalogue, the rules and bench JSON Schemas, site/public/schema/cerberus.json
# and the landing page's scan demo, site/schema/demo.json (S19b).
# go test fails while a committed copy is stale.
schema:
    go test ./internal/schema -run '^TestSiteFiles$' -count=1 -update
    go test ./bench -run '^TestSiteDemo$' -count=1 -update

# The docs site (site/, ADR 0015) on http://localhost:3000. Needs Node 24 and
# pnpm; `just check` does not, and the site recipes are separate from it.
site:
    cd site && pnpm install --frozen-lockfile && NEXT_TELEMETRY_DISABLED=1 pnpm dev

# What the site job in CI runs: typecheck, lint, the Go-to-site contract
# test and the build.
site-check:
    cd site && pnpm install --frozen-lockfile
    cd site && pnpm typecheck
    cd site && pnpm lint
    cd site && pnpm test
    cd site && NEXT_TELEMETRY_DISABLED=1 pnpm build

# Links in README.md, docs/ and the rule pages, offline: relative links only.
# CI also checks every link on the built site against a running server
# (site/scripts/check-links.sh).
links:
    lychee --offline --no-progress README.md CONTRIBUTING.md SECURITY.md AGENTS.md docs internal/rules/doc

# The release config and a local snapshot build into dist/ (ADR 0016), with
# GoReleaser from `brew install goreleaser`. Nothing is published.
release-check:
    goreleaser check
    goreleaser release --snapshot --clean

# The tag forms release.yml builds: vX.Y.Z and vX.Y.Z-rc.N.
release-tag-test:
    sh scripts/release-tag_test.sh

# The same checks CI runs, in the same order.
check: fmt-check lint windows test vuln caps release-tag-test workflows secrets
