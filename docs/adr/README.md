# Architecture decision records

Each record follows the Nygard format: status, date, context, decision, consequences, alternatives. Add a new record with the next number; do not edit an accepted record's decision, supersede it with a new one.

| Number | Title | Status |
|---|---|---|
| [0001](0001-go.md) | Write Cerberus in Go | Accepted |
| [0002](0002-positioning.md) | Positioning and name | Accepted |
| [0003](0003-privilege-split.md) | Three jobs with split privileges | Accepted |
| [0004](0004-config-from-base-branch.md) | Configuration comes from the base branch | Accepted |
| [0005](0005-llm-only-adds.md) | The model only adds findings | Accepted |
| [0006](0006-sandboxed-subprocess-scanners.md) | Scanners run as sandboxed subprocesses | Accepted |
| [0007](0007-report-output.md) | Report output: in-house SARIF, fingerprints and sticky comments | Accepted |
| [0008](0008-in-house-github-client.md) | An in-house GitHub client | Accepted |
| [0009](0009-suppressions-and-owner-override.md) | Suppressions and the code owner override | Accepted |
| [0010](0010-openai-compatible-provider.md) | An OpenAI-compatible provider | Accepted |
| [0011](0011-agent-rules-s14.md) | Experimental agent rules AGT-004, AGT-005 and AGT-006 | Accepted |
| [0012](0012-agent-rules-s15.md) | Experimental rules AGT-007, AGT-008, WF-AI and DEP-001, and cerberus explain | Accepted |
| [0013](0013-cerberusbench.md) | CerberusBench: the case format, the harness and D11 | Accepted |
| [0014](0014-model-bench.md) | CerberusBench model runs, the injection overlays and the comparison | Accepted |
| [0015](0015-docs-site.md) | The docs site: one docs system, the Go-to-site contract and a strict CSP | Accepted |
| [0016](0016-release-tooling.md) | Release tooling: release-please, GoReleaser and build provenance attestations | Accepted |
