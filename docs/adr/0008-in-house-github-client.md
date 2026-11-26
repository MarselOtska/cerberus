# 8. An in-house GitHub client

- Status: Accepted
- Date: 2026-11-26

## Context

The Report job posts the sticky summary, the inline review comments and the check run, and resolves the review threads of findings that are gone. It is the one job that holds a token that can write to the repository (ADR 0003), so every line of code linked into it can use that token (T2, T7).

The usual choice is go-github, with a GraphQL library for review threads, which the REST API does not expose. Together they bring dozens of generated packages, an OAuth helper and their own dependencies into that binary, for about ten endpoints. A go-github client also follows redirects, keeps going through every page GitHub offers, and puts the response body into its errors, where GitHub can echo back the request, which holds pull request text (T3).

## Decision

`internal/forge/github` is a small client written on `net/http`. The depguard rule `forge-is-stdlib-only` (`.golangci.yml:102`) allows it only the standard library and `internal/review`, so it cannot import a model SDK, `internal/reason` or a third-party HTTP library.

It does:

- the REST calls Report needs: read a pull request, list, create, update and delete issue comments, create review comments, create a check run;
- one GraphQL query for review threads and one mutation to resolve a thread;
- two endpoints set once, from `GITHUB_API_URL` and `GITHUB_GRAPHQL_URL` as the runner sets them (github.com's by default, or a GitHub Enterprise Server's), with the token in the `Authorization` header only.

It refuses:

- redirects, with `CheckRedirect` (`client.go:180`), so the token is never sent anywhere GitHub points it;
- a pagination link to any other host or scheme (`client.go:446`), and a malformed `Link` header, which fails the call instead of stopping early;
- more than 40 pages of 25 items for any list (`client.go:56`, `:61`), so a pull request with an unbounded comment count fails the run instead of being planned against a partial list. Pages are 25, not GitHub's maximum of 100, so a page of maximum-length comments (25 x 65536 characters x 4 bytes, 6.25 MiB) fits the body cap;
- a response body over 8 MiB (`client.go:52`) and a request over 30 seconds (`client.go:44`);
- response bodies in errors: a `StatusError` (`client.go:105`) names the method, the path template and the status, never the body or the URL sent;
- a cookie jar, so no state carries from one response to the next request.

## Consequences

- S10 adds no module dependency, and capslock (`scripts/capslock-check.sh`) shows NETWORK only where it belongs, in `internal/forge/github`.
- Every endpoint is ours to keep up with GitHub's API. A new call means a new method and an `httptest` table test, not an upgrade.
- GitHub returns a bot's login as `github-actions[bot]` over REST and `github-actions` over GraphQL. The client adds `[bot]` to a GraphQL author whose type is `Bot` (`api.go:274`), so the planner compares one form; without it the summary would be posted again on every push.
- A rate limit is retried once: on 403 or 429 with `Retry-After`, or 403 with `x-ratelimit-remaining: 0`, the client waits `Retry-After` (5 s when a 429 names none, at most 60 s) and sends the same request again (`client.go:270`). A write is retried only then, because GitHub refused it before applying it. A server error is not retried; the run fails with exit 2, and the next push posts again.

## Alternatives

- **go-github with githubv4.** Rejected: the dependency weight in the job that holds the write token, and the redirect, pagination and error behaviour above, which would have to be overridden in each call.
- **The `gh` CLI from the workflow.** Rejected: the job would run a second large binary with the token, and the bodies would pass through shell arguments.
