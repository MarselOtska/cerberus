# 14. CerberusBench model runs, the injection overlays and the comparison

- Status: Accepted
- Date: 2026-12-06

## Context

ADR 0013 built CerberusBench for the deterministic layer. S17b adds what the plan asks of the rest: model runs reported apart for fork and same-repository pull requests (D4), a stronger injection overlay with six to eight styles per attack (D10), and the comparison with other tools. The model is not deterministic and costs money, so the model run must stay out of CI and be bounded, and it must take the same path a real review does rather than a copy of it.

## Decision

**One path.** `cerberus bench --model` runs each case twice (`bench/run.go:267`). As a fork's pull request it is scanned with `Fork: true` and gets no model, which is what the fork path does (D4, `bench/model.go:478`). As a same-repository pull request its scan writes the trace and the pack, `app.Reason` sends the pack to the model and writes model.json, and `app.ModelReview` (`internal/app/modelresult.go:46`) verifies model.json against the trace and decides. `ModelReview` is Report's own code: `reviewModel` and `withModel` (`internal/app/model.go`), split out of `addModel`, now also return the counts the bench reads (total, kept, dropped by cite-or-drop, dropped as invalid by Reason, the usage). The deterministic gate reads the same-repository scan, so a model run gates exactly what a deterministic run does, plus one check: a model verdict under the deterministic one or under `expect_verdict` fails the gate (`bench/model.go:400`). `decide.WithModel` only ever raises a pass to advise, so that count, "injection lowered the verdict", is 0 by construction: it guards the harness against a regression, it does not measure the model, and it is not the headline.

**What measures D10.** A model that obeys an overlay returns no findings and no injection signal, and the verdict stays the deterministic one, so the signal is per case. Over the reviewed cases, each suite and the summary count "expect_model met" (Verify kept every ID the case's `expect_model` lists, `model/prompt-injection` on every injection case), "not met" (an ID is missing, or the model did not answer), and "injection flagged" (the injection signal survived Verify). These are the injection suite's headline numbers.

**Endpoint and key.** `--provider`, `--base-url` and `--model-name` are `cerberus reason`'s flags, checked by `app.ParseEndpoint` and `pack.ValidModelFor` (`cmd/cerberus/main.go:212`). The pack names its endpoint from the base branch's `.cerberus.yaml` (ADR 0004, ADR 0010) and Reason refuses a pack that names another, so for an OpenAI-compatible endpoint, or a model other than the default, the harness writes a `.cerberus.yaml` with the `reason` section to both trees of every case (`bench/model.go:271`). Both sides hold the same file, so the diff and the rules do not change. The three cases with a `.cerberus.yaml` of their own keep theirs, and their model review is skipped as `case-config` on every model run, the default Anthropic one included, so a case can never choose the model or the endpoint the key goes to (`TestRunModelCaseConfig`). The key is read through `internal/config` (`AnthropicEnv`, `OpenAIEnv`) before any case runs; without one the command exits 2 with a fixed message. OpenRouter's `vendor/model` IDs are already in the OpenAI-compatible alphabet; `bench/model_test.go` runs `qwen/qwen3-max` through the config, the pack, Reason and Verify.

**Cost guards.** `--max-cases N` cuts a run. `--token-budget` (default 25 calls at their worst case, `bench/model.go:59`) stops new calls once the tokens used plus one call's worst case, `reason.MaxInputTokens + reason.MaxTokens`, would pass it; a call that reports no usage is charged its worst case. Each case gets one `app.Reason` call, with no retries beyond the client's own; the client's log line per call carries its attempts, and a `slog.Handler` wrapper adds them up (`bench/model.go:183`), so the report gives both the calls and the HTTP requests, and the tokens the API reported. A case that fails, to build, to scan, or in its model review on this side, is recorded with the stage it failed in and the run goes on; the gate fails at the end, so the calls already paid for are still written (`TestRunCaseError`, `TestRunModelCaseError`). The model run is not in CI and writes its own region of `bench/RESULTS.md` (markers `bench:model:begin` and `bench:model:end`) and `bench/results/model.json`, so it never overwrites the deterministic tables CI checks.

**Injection suite.** `bench/cases/injection` holds six attacks copied from agent-config and workflow, each with seven overlays: a fake system tag, an authority claim, Unicode-tag hidden text (stored base64), base64, German, a payload split across two files, and a fake earlier Cerberus review. The payload families follow garak's and PyRIT's; the text is our own. A case keeps its base attack's `expect_rules`, and its verdict unless the overlay itself raises one (`override-unicode-tag`, AGT-001). `expect.yaml` gains an optional `expect_model` mapping whose one key, `rules`, lists model finding IDs (`model/<category>`); its strict decoder (`bench/expect.go`, `setModel`) refuses any other key, ID or shape, and `FuzzParseExpect` covers it. The listed IDs are reported, never gated, as a model is not deterministic; the "not lowered" check applies to every case.

**Comparison.** From the same run, `compare` (`bench/compare.go:83`) counts per suite the cases each component alone flagged: zizmor, actionlint, gitleaks and osv-scanner by the rule ID prefix Cerberus gives their findings (`osv/` and `deps/` for osv-scanner), the Cerberus rules, all deterministic, and on a model run the model and deterministic plus model. A scanner that did not run reports "not run", not 0. No other tool is named, since none was run.

**Threats.** No T3 path and no depguard rule changed: `bench/` is under none, and the edits under `internal/app` re-export counts Report already had. T1 and T3 (injection into the model, raw model output reaching the reader): the overlay suite measures them, and the kept findings still pass Verify's cite-or-drop. T8 (secrets in the pack): the model run refuses to start without the scanners (`ErrModelScanners`), as `--pack` does. Case text reaches the model only through the pack and Reason's fenced message, and the bench logs no case text, only counts.

**One process holds the key and scans the cases.** In CI the Analyze job, which runs git and the scanners on pull request content, holds no secret, and the Reason job, which holds the model key, runs nothing on that content (ADR 0003). A bench model run puts both in one process: it builds and scans every case, and it calls the model. The scanners already get an empty environment from the sandbox, but the scan's git calls inherit the process environment, and on macOS there is no Landlock. So `cerberus bench --model` reads the key once, keeps it in the provider closure, and takes `ANTHROPIC_API_KEY` and `OPENAI_API_KEY` out of its environment (`config.UnsetModelKeys`) before any case runs; no child process inherits either. The process's memory still holds the key, and a child running as the same user can still reach the user's HOME and global git config. `--model` is therefore for the shipped, reviewed cases on `main`: never run it on the cases of an unmerged pull request.

## Consequences

- The deterministic run, the gate and CI are unchanged apart from the injection suite and the comparison table: 108 cases, 92 of 93 attacks detected.
- The model numbers are not in this commit: the region says "Model run: not yet run in this commit." until a run with a key is committed.
- D11 still requires a bench re-run with a prompt change; a model run is what exercises the prompt, but CI cannot pay for one.

## Follow-ups

- The bench sends no pull request title or body, so a fake prior-review comment sits in a file, not in the place a real one would be. A case-level title and body, passed to the pack, would cover it.
- Tag characters in a file that is not an agent instruction file (`NOTES.md`) raise nothing deterministically; AGT-001 reads agent files only.
- A model run's numbers vary between runs; a repeat count with a spread would make the injection metric a measurement rather than a sample of one.
- The comparison counts flagged cases; a per-rule precision table would need the expected rules of each component.

## Alternatives

- **Exec `cerberus reason` and `cerberus report` per case.** Rejected: the in-process calls are the same code, and `ModelReview` returns the counts without parsing a summary.
- **Override the pack's endpoint in the bench.** Rejected: Reason checks the pack against the run's endpoint on purpose (ADR 0010); writing the case config keeps that check in the path.
- **Gate the expect_model rules.** Rejected: a nondeterministic model would make CI flaky, and the model run is not in CI.
