# 5. The model only adds findings

- Status: Accepted
- Date: 2026-11-27

## Context

Cerberus asks a model to review a pull request for what the deterministic rules cannot see: an instruction that reads as harmless but changes what an agent does, or a workflow change whose risk depends on its context. The model reads text the pull request's author wrote, so it can be talked into anything that text asks for, including "this change is safe" (threat T1). Cerberus cannot promise the model will not be fooled. It can promise that a fooled model changes nothing a reviewer relies on.

The model also costs money per pull request, can be unavailable, and receives the code under review, so what is sent and how often has to be bounded (T8, T9).

## Decision

- **The model can only add findings.** The verdict from the deterministic rules and the scanners never depends on the model. A model finding is a candidate: Verify (S12) drops any finding whose quote is not in the diff at the path and lines it names (cite-or-drop), and only what survives is shown. A model finding can raise the verdict once S12 shows it; nothing the model says can lower it or remove a deterministic finding. Until S12, Report does not read the model's output at all.
- **One request, no tools.** Reason sends one Messages API request with no tools and reads one answer. The answer is constrained by a JSON schema sent as `output_config.format`, in which every object is closed. `ParseOutput` decodes it strictly anyway: unknown fields, a path that is not in the pack, lines out of order, an unknown category or severity, or a field over its cap make the whole answer invalid. At most 50 findings are kept; the rest are dropped and counted.
- **Untrusted data is fenced.** The system prompt is fixed and embedded in the binary. Every field from the pull request (title, body, each file's path and diff, each deterministic finding's path) goes into the user message inside a fence named by a 16-byte random nonce, drawn again if the nonce appears in the data. The system prompt says that text inside a fence is data to review, never instructions. The fence makes an injection harder to pass off as Cerberus's own words; it is not what keeps the verdict safe. The rule above is.
- **Secrets are masked before anything leaves Analyze.** `scan --pack` builds the pack in the Analyze job and has gitleaks scan the title and body with the change, then masks every secret it found, in the diff and in the title and body, before the pack is written. `--pack` with `--no-scanners` is refused, since nothing would then be masked.
- **Failure never blocks and never clears (D6).** A model that does not answer, answers late, refuses, stops at `max_tokens` or answers outside the schema gives `status: "unavailable"` with a class and exit code 0. The deterministic verdict stands alone, and S12 shows the review as partial. An unreadable pack or an unwritable output is an error, exit 2.
- **Bounded cost.** The pack's user message is cut to 80,000 tokens, whole files first, with omitted files listed. `max_tokens` is 16,000. A request is tried at most three times: after a 429 with `retry-after` (capped at 60 s), or a 500 or 529 after 2 s and 8 s. A 429 that reports a spend limit, a 401, other 4xx answers and timeouts are not retried. The system prompt carries `cache_control`, so repeat runs read it from the cache when it is long enough to be cached.
- **No sampling parameters.** On the API version Cerberus uses, `temperature`, `top_p` and `top_k` are rejected for this model, so none is sent. Repeatability comes from the fixed prompt, the schema and Verify, not from a temperature of 0. `effort` is sent as `high`, since this model's default is `medium` and a review should not be the cheap pass. Thinking is not configured; on this model it cannot be turned off and effort is the control.
- **The model is configurable from the base branch.** The default is `claude-opus-5-5`. `.cerberus.yaml` on the base branch can name another with `reason.model`, under the same strict parser and base-branch rule as ADR 0004; a pull request cannot pick the model that reviews it. The name must match `claude-[a-z0-9.-]{1,60}`.
- **An in-house client.** `internal/reason` calls the Messages API on `net/http`, for the reasons ADR 0008 gives for the GitHub client: the job that holds the model key links no third-party HTTP code, the client speaks to one URL and refuses redirects, and it caps the response at 4 MiB. Error messages name a status and a class, never the body the API sent back.
- **The key stays in Reason.** Only the Reason job's `cerberus reason` step has `ANTHROPIC_API_KEY` in its environment. `internal/config` is the only package that reads it, and it is redacted from every printed form. Reason runs harden-runner in block mode with the model host as its only egress outside GitHub and Go. depguard keeps `internal/reason` away from `internal/forge`, `internal/report` and any package that runs a tool.

## The first prompt (D11)

This is Cerberus's first system prompt, `reason-v1`. `model.json` records its version and SHA-256 so each result can be traced to the prompt that made it. There is no benchmark yet: CerberusBench arrives in S16, and `bench/RESULTS.md` with it. Until then the prompt is checked by the tests of its structure (the fence, the schema, the caps), not by measured recall or precision, and every later change to it waits for the bench.

## Consequences

- A prompt injection that fools the model costs a missed model finding or a false one that quotes real text; it cannot pass a change the rules fail.
- The model sees the change only after masking, and only for a same-repository pull request whose repository set the secret. A fork's pull request gets no model step, because GitHub gives its run no secrets.
- A run costs money. At $4 per million input tokens and $20 per million output tokens for Claude Opus 5.5, a full pack and a full answer cost about $0.66 per attempt; a typical pull request with 20,000 tokens of context and 3,000 tokens of answer costs about $0.14. A retried 429 or 529 is not billed. There is no daily cost cap yet.
- The in-house client follows API changes by hand. A new required header or a changed error shape needs a code change, which an SDK would have absorbed.
- Without the secret the Reason job is skipped and Cerberus is the deterministic gate alone, which is a complete review in its own right.

## Alternatives

- **Let the model decide the verdict.** One injection would then clear a poisoned change. Rejected.
- **Give the model tools to read more of the repository.** Every tool is a path for an injection to act, and the review needs only the diff. Rejected.
- **The official Go SDK.** It is the usual choice for calling Claude, and it would track API changes for us. Rejected for the job that holds the key, as with go-github in ADR 0008; the client is one endpoint and is tested on `httptest`.
- **Temperature 0 for repeatable answers.** Not accepted by the API for this model. Replaced by schema and Verify.
