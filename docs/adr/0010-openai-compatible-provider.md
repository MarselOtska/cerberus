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
  - `max_completion_tokens`, and not the older `max_tokens`. A server old enough to ignore it is still bounded by the 4 MiB response cap and the attempt timeout;
  - no tools, no sampling settings and no streaming.

  The two clients share one transport (`internal/reason/client.go`): no proxy, no redirect, no cookie jar, a 4 MiB response cap, a 5-minute attempt timeout, at most three attempts, and one log line per call with no content. A contract test (`internal/reason/contract_test.go`) runs the same twelve situations against both dialects and requires the same `Response` and `Error` from each, so `model.json`, Verify and Report do not depend on which API answered.
- **The standard library, not an SDK.** The client is `net/http` and `encoding/json`, as the Anthropic client is (ADR 0005, ADR 0008). An SDK would add a dependency graph to the one process that holds the key. It would also bring retries, proxies and logging that we would then have to switch off. depguard still allows `internal/reason` only the standard library, `internal/pack` and `internal/review`.
- **`base_url` comes only from the base branch's config.** Like every other setting, it is read from the base branch's `.cerberus.yaml` (ADR 0004). Analyze writes it into `pack.json`. A pull request that edits `.cerberus.yaml` changes nothing until it is merged (`cmd/cerberus/testdata/script/59-config-openai-pack.txtar`). Both `internal/config` and `internal/pack` validate it:
  - provider `openai` needs both `base_url` and `model`;
  - `base_url` is refused for provider `anthropic`;
  - an Anthropic pack carries neither field, so it is byte-identical to before.
- **Reason takes the key's destination from its own invocation, not from the pack.** Analyze holds no secret and its output is untrusted (T4), so the pack does not choose where the key goes. `cerberus reason` has its own flags, `--provider` (default `anthropic`) and `--base-url` (default empty), checked by `app.ParseEndpoint` (`internal/app/reason.go:49`) with the same rule as the pack's `base_url`.
  - Reason refuses a pack whose provider or `base_url` is not exactly the flags' (`internal/app/reason.go:87`). It exits 2, writes nothing, reads no key and sends no request (`cmd/cerberus/testdata/script/57-reason-usage.txtar`).
  - The client is built from the flags; only the model name comes from the pack.
  - The caller who runs Reason states the endpoint, and the base config states it again through the pack. Both must agree.
- **http only to loopback.** `base_url` must be `https` to any host, or `http` to `localhost`, `127.0.0.1` or `::1`. It has a host and no user, password, query or fragment, is at most 256 bytes, and must already be in the form `url.Parse` writes back.
  - `OPENAI_API_KEY` is required unless the host is loopback. A local server needs no key, and an empty key sends no `Authorization` header.
  - The Anthropic key is read only for provider `anthropic`, and is only ever sent to the fixed `https://api.anthropic.com/v1/messages` (`cmd/cerberus/provider_test.go` plants both keys and checks where each goes).
  - For an `http` URL the client's dialer refuses any address that is not loopback (`loopbackOnly`, `internal/reason/client.go:92`). A resolver or hosts file that maps `localhost` elsewhere makes the dial fail; it does not send the key or the diff there.
- **The model name is checked per provider.** Anthropic model names keep the Claude pattern. OpenAI-compatible names may also hold capitals, `_`, `:` and `/`, as in `llama3.1:8b` or `meta-llama/Llama-3.1-8B-Instruct`, up to 128 bytes. `model.json` does not name its provider, so Verify checks its model name against the pack's provider with `pack.ValidModelFor` (`internal/verify/verify.go:132`, `ErrModel`).
- **The Action stays Anthropic.**
  - `review.yml` is unchanged. It passes only `ANTHROPIC_API_KEY`, runs `cerberus reason` with no `--provider` or `--base-url`, which allows Anthropic only, and harden-runner on Reason allows only `api.anthropic.com` as the model host.
  - A repository that sets provider `openai` gets a partial review in the Action:
    - With no `anthropic-api-key` secret, Reason is skipped, and Report runs with `--model-skipped no-key`.
    - With the secret set, `cerberus reason` refuses the pack, because it names another endpoint than the flags. It exits 2 before any key is read or request sent, and writes no `model.json`. The Reason step fails, the "Mark the model review as run" step does not run, and Report's "Choose the model flags" step picks `--model-skipped not-run`.
  - Either way, Report marks the review as partial, without the model.
  - Opening the Action to other hosts waits for a per-host egress allowlist taken from the config. Allowing every host would let a compromised Reason job send the key anywhere.

## Consequences

- A team can review with a local model, and then the diff does not leave the machine (`docs/zero-egress.md`). Secret masking runs as before, because masking happens in Analyze, before the provider is known.
- A compromised Analyze job could rewrite `provider` or `base_url` in `pack.json`. Reason then refuses the pack before it reads a key, because the pack no longer names the endpoint of the invocation. It cannot send a key elsewhere. It still picks the model on the endpoint the invocation allows: on a hosted router that can mean the most expensive model (T8) or a weak one that finds nothing (T1), which is not visible as a partial review. A `--model` flag that must match, like `--base-url`, is a follow-up.
- Reason now reads the key after it has decoded the pack and matched it against the flags. A run with both a bad pack and no key now reports the pack error. Both cases still exit 2 and write no `model.json`.
- Running Reason by hand against a local model now takes the endpoint twice: in the base branch's `.cerberus.yaml`, and as `--provider openai --base-url URL` (`docs/zero-egress.md`).
- Local models are slower and have smaller contexts. The 80,000-token pack and the 5-minute attempt timeout are unchanged, so a slow model can time out and leave the review partial. The server's context length must hold the pack, and Ollama's default does not.
- A second dialect is a second parser of untrusted responses. It keeps the same caps and the same rules: the API's error message is dropped unread, and the error type and request ID must match `^[A-Za-z0-9_-]{1,128}$`.

## Alternatives

- **The official OpenAI Go SDK, or a multi-provider library.** Rejected for the reasons above: dependencies in the key-holding process, and defaults (proxy, retries, redirects) we would have to undo and then keep undone.
- **A client per vendor (Gemini, Mistral, Bedrock and others).** Rejected for now. Each adds a parser and a set of status codes to test. The OpenAI dialect already reaches most of them, and the provider list can grow later.
- **The OpenAI Responses API.** Rejected. Local servers mostly speak Chat Completions, and one dialect has to serve both local and hosted models.
- **`base_url` from the pack alone.** Rejected. Analyze writes the pack without secrets, so it would choose where the key goes.
- **`base_url` from a flag or an environment variable alone.** Rejected. The caller's environment is not the base branch, and the config is reviewed like code. The flag is a second statement that must match the config, not a replacement for it.
- **Plain http to any host.** Rejected. The key and the masked diff would cross the network in clear text. A LAN server can sit behind TLS, or be reached through an SSH tunnel to localhost.
- **Opening the Action's egress to any `base_url` now.** Rejected until the allowlist can be derived from the base config, as described above.
