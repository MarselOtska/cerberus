// The landing page's data mapping (S19b): the scan demo Go writes, the rule
// cards and the bench rows, read from the real files.
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { BenchReport, RulesCatalogue, ScanDemo } from '../lib/contract';
import { benchRows, diffLines, ruleCards } from '../lib/landing';

const root = path.resolve(import.meta.dirname, '..', '..');
const readJSON = (rel: string): unknown => JSON.parse(readFileSync(path.join(root, rel), 'utf8'));

describe('diffLines', () => {
  it('marks added and removed lines and keeps the rest', () => {
    expect(diffLines('a\nb\nc\n', 'a\nx\nc\nd\n')).toEqual([
      { kind: 'same', text: 'a' },
      { kind: 'del', text: 'b' },
      { kind: 'add', text: 'x' },
      { kind: 'same', text: 'c' },
      { kind: 'add', text: 'd' },
    ]);
  });

  it('handles empty files', () => {
    expect(diffLines('', 'a\n')).toEqual([{ kind: 'add', text: 'a' }]);
    expect(diffLines('', '')).toEqual([]);
  });
});

describe('ruleCards', () => {
  it('links every rule to its page and keeps its stage', () => {
    const rules = RulesCatalogue.parse(readJSON('site/schema/rules.json'));
    const cards = ruleCards(rules);
    expect(cards.map((c) => c.id)).toEqual(rules.map((r) => r.id));
    for (const c of cards) {
      expect(c.href).toBe(`/docs/rules/${c.id}`);
      expect(['stable', 'experimental']).toContain(c.stage);
    }
  });
});

describe('benchRows', () => {
  it('maps each suite of the deterministic results', () => {
    const report = BenchReport.parse(readJSON('bench/results/deterministic.json'));
    const rows = benchRows(report);
    expect(rows.map((r) => r.suite)).toEqual(report.suites.map((s) => s.suite));
    for (const [i, r] of rows.entries()) {
      const s = report.suites[i];
      expect(r).toEqual({
        suite: s?.suite,
        cases: s?.cases,
        detected: s?.detected,
        knownMiss: s?.known_miss,
        blocked: s?.blocked,
        falsePositives: s?.false_positives,
      });
    }
  });
});

describe('scan demo', () => {
  it('parses site/schema/demo.json, which TestSiteDemo writes', () => {
    const demo = ScanDemo.parse(readJSON('site/schema/demo.json'));
    expect(demo.output).toMatch(/^verdict: /m);
    expect(demo.after).not.toBe(demo.before);
    expect(diffLines(demo.before, demo.after).some((l) => l.kind === 'add')).toBe(true);
  });
});
