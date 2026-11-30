# 10. An OpenAI-compatible provider

- Status: Accepted
- Date: 2026-11-30

## Context

Until now, Reason could send a pack to one API only: Anthropic's Messages API, with `ANTHROPIC_API_KEY`. Some teams cannot let a diff leave their network at all (T9). Others already pay for another provider. Local model servers such as Ollama, vLLM and llama.cpp, and most hosted providers, accept the OpenAI Chat Completions dialect. Supporting that one dialect covers all of them.

Supporting a second provider widens three things an attacker wants:

- where the masked pack goes (T2, T9);
- where a model key goes (T2);
- what Reason will accept as an answer (T1).

The model URL becomes a setting. If a pull request could set it, the pull request would choose where its own review is sent, and where the key goes with it (T5).

## Decision

- **One OpenAI-compatible client, not one client per vendor.** `reason.provider: openai` selects `internal/reason/openai.go`. It sends to `<base_url>/chat/completions` with:
  - the same system prompt and user text as the Anthropic client;
  - the same JSON schema, as `response_format` `json_schema` with `strict: true`;
  - `max_completion_tokens`;
  - no tools, no sampling settings and no streaming.

  The two clients share one transport (`internal/reason/client.go`): no proxy, no redirect, no cookie jar, a 4 MiB response cap, a 5-minute attempt timeout, at most three attempts, and one log line per call with no content. A contract test (`internal/reason/contract_test.go`) runs the same twelve situations against both dialects and requires the same `Response` and `Error` from each, so `model.json`, Verify and Report do not depend on which API answered.
- **The standard library, not an SDK.** The client is `net/http` and `encoding/json`, as the Anthropic client is (ADR 0005, ADR 0008). An SDK would add a dependency graph to the one process that holds the key. It would also bring retries, proxies and logging that we would then have to switch off. depguard still allows `internal/reason` only the standard library, `internal/pack` and `internal/review`.
- **`base_url` comes only from the base branch's config.** Like every other setting, it is read from the base branch's `.cerberus.yaml` (ADR 0004). Analyze writes it into `pack.json`, and Reason reads it from there. A pull request that edits `.cerberus.yaml` changes nothing until it is merged (`cmd/cerberus/testdata/script/59-config-openai-pack.txtar`). Both `internal/config` and `internal/pack` validate it:
  - provider `openai` needs both `base_url` and `model`;
  - `base_url` is refused for provider `anthropic`;
  - an Anthropic pack carries neither field, so it is byte-identical to before.
- **http only to loopback.** `base_url` must be `https` to any host, or `http` to `localhost`, `127.0.0.1` or `::1`. It has a host and no user, password, query or fragment, is at most 256 bytes, and must already be in the form `url.Parse` writes back.
  - `OPENAI_API_KEY` is required unless the host is loopback. A local server needs no key, and an empty key sends no `Authorization` header.
  - The Anthropic key is read only for provider `anthropic`, and is only ever sent to the fixed `https://api.anthropic.com/v1/messages`. A pack naming provider `openai` cannot send it anywhere.
- **The model name is checked per provider.** Anthropic model names keep the Claude pattern. OpenAI-compatible names may also hold capitals, `_`, `:` and `/`, as in `llama3.1:8b` or `meta-llama/Llama-3.1-8B-Instruct`, up to 128 bytes. `model.json` does not name its provider, so Verify accepts either alphabet.
- **The Action stays Anthropic.**
  - `review.yml` is unchanged. It passes only `ANTHROPIC_API_KEY`, and harden-runner on Reason allows only `api.anthropic.com` as the model host.
  - A repository that sets provider `openai` gets a partial review in the Action:
    - With no `anthropic-api-key` secret, Reason is skipped.
    - With the secret set, `cerberus reason` exits 2 before any request: a remote `base_url` has no `OPENAI_API_KEY`, and a loopback `base_url` finds no server on the runner.
  - Either way, Report marks the review as not including the model.
  - Opening the Action to other hosts waits for a per-host egress allowlist taken from the config. Allowing every host would let a compromised Reason job send the key anywhere.

## Consequences

- A team can review with a local model, and then the diff does not leave the machine (`docs/zero-egress.md`). Secret masking runs as before, because masking happens in Analyze, before the provider is known.
- A compromised Analyze job could rewrite `base_url` in `pack.json`; Analyze holds no secret, and the pack is an artifact Reason trusts only as far as `pack.Decode` checks it. In the Action, the result is limited:
  - A remote host needs `OPENAI_API_KEY`, which the Action never sets.
  - A loopback host reaches only the runner itself, under harden-runner's block mode.
- Reason now reads the key after it has decoded the pack, because the pack names the provider. A run with both a bad pack and no key now reports the pack error. Both cases still exit 2 and write no `model.json`.
- Local models are slower and have smaller contexts. The 80,000-token pack and the 5-minute attempt timeout are unchanged, so a slow model can time out and leave the review partial. The server's context length must hold the pack, and Ollama's default does not.
- `localhost` is resolved by the system resolver. A hosts file that maps it elsewhere is outside what Cerberus checks; `127.0.0.1` or `::1` avoids the question.
- A second dialect is a second parser of untrusted responses. It keeps the same caps and the same rules: the API's error message is dropped unread, and the error type and request ID must match `^[A-Za-z0-9_-]{1,128}$`.

## Alternatives

- **The official OpenAI Go SDK, or a multi-provider library.** Rejected for the reasons above: dependencies in the key-holding process, and defaults (proxy, retries, redirects) we would have to undo and then keep undone.
- **A client per vendor (Gemini, Mistral, Bedrock and others).** Rejected for now. Each adds a parser and a set of status codes to test. The OpenAI dialect already reaches most of them, and the provider list can grow later.
- **The OpenAI Responses API.** Rejected. Local servers mostly speak Chat Completions, and one dialect has to serve both local and hosted models.
- **`base_url` from an environment variable or a flag.** Rejected for the Action, since the caller's environment is not the base branch. It also gives the pull request's workflow run one more way to point the key elsewhere. The config is reviewed like code.
- **Plain http to any host.** Rejected. The key and the masked diff would cross the network in clear text. A LAN server can sit behind TLS, or be reached through an SSH tunnel to localhost.
- **Opening the Action's egress to any `base_url` now.** Rejected until the allowlist can be derived from the base config, as described above.
