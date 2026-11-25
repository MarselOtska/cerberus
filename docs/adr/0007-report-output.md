# 7. Report output: in-house SARIF, fingerprints and sticky comments

- Status: Accepted
- Date: 2026-11-25

## Context

The Report job turns verified findings into three outputs: a pull request comment with inline review comments, a check run with annotations, and a SARIF file for code scanning. Every finding carries text the pull request author chose: the path, the evidence and, through the model, the message. GitHub renders comments as Markdown, so that text can carry links, images, HTML, mentions and invisible runes into a page reviewers trust (T3, T10).

Report runs on every push. Without a stable identity per finding, each push would post the same comments again, and a reviewer could not tell a new finding from an old one. GitHub also caps what one run can send: 65536 characters per comment, 65535 per check summary and 50 annotations per request.

Report holds the only write token, so its dependencies are part of the security core.

## Decision

- **One sanitizer file.** Only `internal/report/sanitize.go` may call `Untrusted.Raw` inside Report; forbidigo enforces it. PR text leaves it as an escaped Markdown code span or fenced block (fence longer than any backtick run inside), as an API path only when `render.Escape` would leave it unchanged, as a SARIF URI with every segment percent-encoded and ":" encoded too, so no path can give it a scheme, or as a SHA-256 fingerprint. A message outside a span is escaped, every ASCII punctuation character is backslash-escaped, and it goes into a code span instead if it holds anything on a denylist of what GitHub links after parsing: "@", "#", "<", a backtick, "://", "www.", an emoji shortcode, a reference such as GH-1 or JIRA-12, or a word of 7 or more hex digits.
- **SARIF written in-house.** The writer emits the SARIF 2.1.0 subset GitHub code scanning reads: rules with CWE tags and `security-severity` scores (3.0, 5.5, 8.0, 9.5), results with `partialFingerprints`, and relative URIs under `%SRCROOT%`.
- **Fingerprints.** A fingerprint is SHA-256 over the version string `cerberus/v1`, the rule, the path, the evidence and an occurrence index, each part length-prefixed so that no two splits of the same bytes collide. The line is left out, so an edit above a finding does not make it new. The version starts a new series if the identity ever changes.
- **Sticky comments.** One summary comment, opened by a hidden marker, is updated in place; extra summaries by the bot are deleted. Each inline comment opens with a marker holding its fingerprint. A run creates inline comments only for fingerprints not already posted, resolved threads included, at most 30 per run, and resolves the bot's open threads whose finding is gone. Only comments whose author is the bot count, and a marker counts only at the very start of a body, so a marker quoted in evidence is ignored.
- **Attack tests.** `attack_test.go` renders a corpus of hostile inputs through every output and parses the result with goldmark (GFM): every node must be of an allowed kind, every rune visible, and every piece of PR text inside a code span or block.

## Consequences

- Report adds no dependency for SARIF. The attack tests use goldmark, which `internal/rules` already depends on; Report itself does not import it.
- A finding on a path that escaping would change appears in the summary only, not as an inline comment or annotation.
- Moving a finding to another file, or changing its evidence, gives it a new fingerprint: the old thread is resolved and a new comment posted.
- A resolved thread counts as posted, so the author is not asked again on every push. If a finding comes back after Cerberus resolved its thread, no new inline comment appears; the summary and the check run still list it.
- Fingerprints are numbered in the order decide gives the findings, before any sorting, so a duplicate finding has the same fingerprint in comments and in SARIF.
- The prose denylist cannot know every custom autolink a repository sets up; one with no dash before a digit, such as PROJ123, still renders as a link. Messages are fixed rule text today. When model messages reach Report, they should always go in a code span.
- A workflow in the same repository can post as the bot with a forged finding marker. That hides only the matching inline comment; the summary and the check run still list the finding.
- At most 30 inline comments and 50 annotations per run; the rest are in the summary.
- The SARIF writer covers only what we emit. A new SARIF feature means extending it and its tests.

## Alternatives

- **go-sarif (v3.3.2).** Rejected: it pulls testify, gojsonschema, uuid and a YAML library into the binary that holds the write token, for a format we write a small fixed subset of.
- **Fingerprint including the line.** Rejected: every edit above a finding would post it again.
- **A new comment per push.** Rejected: it buries the review in repeats, the failure reviewdog documents for unbounded comment runs.
- **HTML-escaping instead of code spans.** Rejected: GitHub's Markdown still autolinks, mentions and renders emoji shortcodes in escaped prose; a code span shows text literally.
