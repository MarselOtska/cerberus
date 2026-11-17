## What and why

<!-- One or two sentences. Link the issue if there is one. -->

## Tier

<!-- See AGENTS.md. Any change to a T3 path is T3. -->

- [ ] T0: typo or one-liner
- [ ] T1: one file
- [ ] T2: several files or new behaviour
- [ ] T3: security core

## T3 threat check

<!-- Delete this section for T0 to T2. -->

- [ ] I checked this change against threats T1 to T10 and listed the ones it touches below.
- [ ] A different model or person than the author reviewed it.
- [ ] If a system prompt changed, `bench/RESULTS.md` is updated from a new bench run (D11).

Threats touched:

## Checklist

- [ ] Tests added or updated (table tests, go-cmp).
- [ ] `just check` passes locally.
- [ ] Any new GitHub Action is pinned by full commit SHA.
- [ ] Every commit is signed off (`git commit -s`, DCO).
