---
title: Rules
description: The deterministic rules, one page each, from the same files cerberus explain prints.
---

Each rule page is read from `internal/rules/doc/<ID>.md`, the same file `cerberus explain <ID>` prints from the binary. A stable rule's finding at or above `fail_on` fails the change. An experimental rule advises only and never fails a change, whatever its severity (ADR 0011, ADR 0012).

The scanner findings (`zizmor/...`, `actionlint/...`, `gitleaks/...`, `osv/...`) are documented by those tools.
