# Zero egress: review with a local model

Cerberus can run the whole review on one machine, model included, so that no part of the change leaves it. This page shows how to set that up with Ollama, and says exactly what does and does not cross the network. The design is in ADR 0010; the threat it answers is T9 in `docs/threat-model.md`.

This works with the CLI. The GitHub Action still sends the pack only to Anthropic. A repository that sets a local model gets a partial review in the Action, with the deterministic checks only (ADR 0010).

## Configure

In `.cerberus.yaml` on the base branch, not in the change under review (ADR 0004):

```yaml
version: 1
reason:
  provider: openai
  base_url: http://localhost:11434/v1
  model: qwen2.5-coder:32b
```

- `provider: openai` selects the OpenAI-compatible Chat Completions client. Ollama, vLLM, llama.cpp's server and LM Studio all speak this dialect.
- `base_url` is the API root. Cerberus appends `/chat/completions`. Plain `http` is accepted only for `localhost`, `127.0.0.1` and `::1`; any other host must use `https`.
- `model` is the name the server knows the model by. It may hold letters, digits, `.`, `_`, `:`, `/` and `-`, up to 128 bytes.
- `OPENAI_API_KEY` is not needed for a loopback `base_url`. If it is unset, no `Authorization` header is sent. If it is set, it is sent to the local server.

Changing the model or the URL is a change to the base branch's config, reviewed like any other.

## Prepare the model server

```sh
ollama pull qwen2.5-coder:32b      # needs the network once, outside Cerberus
OLLAMA_CONTEXT_LENGTH=65536 ollama serve
```

- **Context length.** The pack is cut to 80,000 tokens, and the reply can be up to 16,000. Ollama's default context is far smaller, and a server that cuts the prompt reviews only part of the change without saying so. Give it as much context as the model and the machine allow, through `OLLAMA_CONTEXT_LENGTH` or `num_ctx` in a Modelfile.
- **Structured output.** The request asks for a strict JSON schema through `response_format`. Use a server version that supports structured outputs on its OpenAI-compatible endpoint. An answer that does not fit the schema is dropped, and the review is marked partial.
- **Speed.** Each attempt has 5 minutes, and `cerberus reason` stops after 11. A model too slow for that times out, and the review says the model did not run.

## Run

```sh
cerberus scan --base main --head HEAD --trace trace/ --pack pack.json
cerberus reason --pack pack.json --out model.json
cerberus report --pack pack.json --model model.json trace/
```

`report` without `--post` prints the result and writes files only. Add `--sarif` or `--summary` to keep them.

## What leaves the machine

Nothing from the change, as long as you do not pass `--post`.

| Step | Network use |
|---|---|
| `scan` | None. It reads the repository through the local `git` binary. zizmor runs with `--offline`. osv-scanner runs with `--offline` and checks dependencies only against a local `--osv-db DIR`; without one, dependencies are not checked and the report says so. gitleaks and actionlint work on local files. |
| `reason` | One request, to `base_url` and nowhere else. The client ignores `HTTP_PROXY` and `HTTPS_PROXY`, follows no redirect and keeps no cookies, so a proxy setting or a redirect from the server cannot send the pack elsewhere. With a loopback `base_url` the request does not leave the host. |
| `report` | None without `--post`. With `--post` it writes findings to the GitHub API with `GITHUB_TOKEN`: the summary, inline comments and a check run. These hold rule IDs, paths, lines, fixed messages and masked evidence, for a repository GitHub already hosts. |
| `doctor`, `replay` | None. |

Outside Cerberus:

- Installing Cerberus with `go install` downloads Go modules.
- Pulling a model downloads it.
- The model server is its own program; check its settings for update checks or telemetry.

How this is enforced:

- On Linux with Landlock ABI 4 or later, the scanners run with TCP denied, so a scanner cannot reach the network even if it tries. From ABI 10, UDP is denied as well.
- On macOS there is no network sandbox for the scanners. They are run offline but not prevented from connecting, and the report says the isolation is reduced. `--require-sandbox` turns reduced isolation into an error.
- `reason` is not sandboxed. What keeps it local is that it sends only to `base_url`, and `base_url` comes only from the base branch.

## What the model sees

The model sees the same pack as with Anthropic:

- the pull request's title and body;
- the diff of each changed file;
- the deterministic findings' rule IDs, severities, paths and lines.

The pack is cut to 80,000 tokens. Masking happens in `scan`, before the provider is known, so it is the same for every provider. Every secret gitleaks found in the change, the title or the body is replaced before the pack is cut, and `--pack` is refused with `--no-scanners`, because then nothing would be masked. A local model never sees a secret that a hosted one would not.

The model's answer is checked the same way as with Anthropic:

- A finding is shown only when its quote is on the head side of the diff at the lines it names.
- It is shown with a fixed message for its category.
- It can turn a pass into advise, but never fails a change (ADR 0005).

A smaller local model may find less. The deterministic rules are the floor either way.
