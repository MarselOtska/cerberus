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

# The same checks CI runs, in the same order.
check: fmt-check lint test vuln caps workflows secrets
