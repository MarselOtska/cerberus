// The Go-to-site contract (ADR 0015). Go writes site/schema/*.json and the
// bench results; these tests parse the real files with the site's Zod
// schemas and hold the Zod schemas to the shape of Go's JSON Schemas, so a
// change on either side that the other does not follow fails CI.
import { readFileSync, readdirSync } from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import { BenchReport, ConfigSchema, RulesCatalogue, shapeOf } from '../lib/contract';

const root = path.resolve(import.meta.dirname, '..', '..');
const readJSON = (rel: string): unknown => JSON.parse(readFileSync(path.join(root, rel), 'utf8'));

describe('rules catalogue', () => {
  it('parses site/schema/rules.json', () => {
    const rules = RulesCatalogue.parse(readJSON('site/schema/rules.json'));
    expect(rules.length).toBeGreaterThan(0);
    for (const r of rules) {
      expect(r.source).toBe(`internal/rules/doc/${r.id}.md`);
    }
  });

  it('has a page for every rule and a rule for every page', () => {
    const rules = RulesCatalogue.parse(readJSON('site/schema/rules.json'));
    const pages = readdirSync(path.join(root, 'internal/rules/doc'))
      .filter((f) => f.endsWith('.md'))
      .map((f) => f.slice(0, -3))
      .sort();
    expect(rules.map((r) => r.id).sort()).toEqual(pages);
  });

  it('refuses a stage the site does not know', () => {
    const [first] = RulesCatalogue.parse(readJSON('site/schema/rules.json'));
    expect(RulesCatalogue.safeParse([{ ...first, stage: 'beta' }]).success).toBe(false);
  });

  it('matches the Go JSON Schema', () => {
    expect(shapeOf(z.toJSONSchema(RulesCatalogue, { io: 'input' }))).toEqual(
      shapeOf(readJSON('site/schema/rules.schema.json')),
    );
  });
});

describe('bench results', () => {
  const files = readdirSync(path.join(root, 'bench/results')).filter((f) => f.endsWith('.json'));

  it('has the deterministic results', () => {
    expect(files).toContain('deterministic.json');
  });

  it.each(files)('parses bench/results/%s', (f) => {
    const report = BenchReport.parse(readJSON(`bench/results/${f}`));
    expect(report.suites.length).toBeGreaterThan(0);
  });

  it('matches the Go JSON Schema', () => {
    expect(shapeOf(z.toJSONSchema(BenchReport, { io: 'input' }))).toEqual(
      shapeOf(readJSON('site/schema/bench.schema.json')),
    );
  });

  it('reads a nil Go slice, written as null, as an empty list', () => {
    const report = readJSON('bench/results/deterministic.json') as Record<string, unknown>;
    expect(BenchReport.parse({ ...report, comparison: null }).comparison).toEqual([]);
  });

  it('rejects a report with a field Go no longer writes', () => {
    const report = readJSON('bench/results/deterministic.json') as Record<string, unknown>;
    expect(BenchReport.safeParse({ ...report, renamed: 1 }).success).toBe(false);
  });
});

describe('.cerberus.yaml schema', () => {
  it('parses site/public/schema/cerberus.json', () => {
    const s = ConfigSchema.parse(readJSON('site/public/schema/cerberus.json'));
    expect(Object.keys(s.properties)).toContain('version');
  });
});
