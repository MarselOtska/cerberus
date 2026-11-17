## What

<!-- One to three sentences: the behaviour before, the behaviour after. No file list here. -->

## Why

<!-- The trigger, with its id: plan step (S3, D8), issue, incident date. If the stated cause was wrong, say what the real one is. -->

## Changes

<!-- One bullet per intent: `path/file.go:42` what changed there and the decision behind it. -->

-

## Scope

<!-- What this PR deliberately does not do, and where the rest lives. -->

## Gates run

<!-- Which workflows and skills actually ran, and when. Only list what ran. -->

- Tier: <!-- T0 / T1 / T2 / T3, see AGENTS.md. Any change to a T3 path is T3. -->
- Built by: <!-- model or person -->
- Reviewed by: <!-- a different model or person than the author; name it -->
- Skills and checks: <!-- e.g. karpathy, tdd, fuzz 60s, code-review -->
- T3 threats touched: <!-- T1 to T10, or "not T3" -->
- System prompt changed: <!-- no, or the bench run and the `bench/RESULTS.md` update (D11) -->

## How to test / verify

<!-- Commands actually run, with actual results. Numbers, not adjectives. -->

    just check   #

## Risk & rollout

<!-- Blast radius and how to undo it. "Low risk, revert the commit." when true. -->

## Notes for reviewers

<!-- Where to start reading and what needs real thought. Omit if nothing. -->

## Checklist

- [ ] Tests added or updated (table tests, go-cmp).
- [ ] `just check` passes locally.
- [ ] Any new GitHub Action is pinned by full commit SHA.
- [ ] Every commit is signed off (`git commit -s`, DCO).
- [ ] No emoji, no tool footer and no AI `Co-Authored-By` trailer in the title, body or commits.
