---
title: Benchmark
description: CerberusBench results, rendered from bench/results/*.json.
---

CerberusBench is a set of known attack changes and benign controls, each a small repository at a base and a head commit (`bench/cases`). `cerberus bench` builds each one, scans it as `cerberus scan` would at the default `fail_on`, and writes the results this page renders. CI runs it on every pull request with the four scanners and the OSV database. The case format is in ADR 0013 and the model runs in ADR 0014.

A case is **detected** when every rule it expects fired, and **blocked** when its verdict is fail. A benign control counts as a **false positive** when it gets any finding.
