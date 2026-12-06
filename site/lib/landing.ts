// Data for the landing page (S19b), mapped from what Go writes.
import type { BenchReport, RuleDoc } from './contract';

export interface DiffLine {
  kind: 'same' | 'add' | 'del';
  text: string;
}

const lines = (s: string): string[] => (s === '' ? [] : s.replace(/\n$/, '').split('\n'));

// diffLines is a line diff by longest common subsequence; the demo files are
// a few lines long.
export function diffLines(before: string, after: string): DiffLine[] {
  const a = lines(before);
  const b = lines(after);
  // lcs[i][j] is the LCS length of a[i:] and b[j:].
  const lcs = Array.from({ length: a.length + 1 }, () => new Array<number>(b.length + 1).fill(0));
  for (let i = a.length - 1; i >= 0; i--) {
    for (let j = b.length - 1; j >= 0; j--) {
      const row = lcs[i] as number[];
      row[j] = a[i] === b[j] ? (lcs[i + 1]?.[j + 1] ?? 0) + 1 : Math.max(lcs[i + 1]?.[j] ?? 0, row[j + 1] ?? 0);
    }
  }
  const at = (i: number, j: number): number => lcs[i]?.[j] ?? 0;
  const out: DiffLine[] = [];
  let i = 0;
  let j = 0;
  while (i < a.length || j < b.length) {
    if (i < a.length && j < b.length && a[i] === b[j]) {
      out.push({ kind: 'same', text: a[i] as string });
      i++;
      j++;
    } else if (j === b.length || (i < a.length && at(i + 1, j) >= at(i, j + 1))) {
      out.push({ kind: 'del', text: a[i++] as string });
    } else {
      out.push({ kind: 'add', text: b[j++] as string });
    }
  }
  return out;
}

export interface RuleCard {
  id: string;
  title: string;
  category: string;
  stage: RuleDoc['stage'];
  href: string;
}

export const ruleCards = (rules: RuleDoc[]): RuleCard[] =>
  rules.map((r) => ({ id: r.id, title: r.title, category: r.category, stage: r.stage, href: `/docs/rules/${r.id}` }));

export interface BenchRow {
  suite: string;
  cases: number;
  detected: number;
  // Attacks the case declares Cerberus does not catch yet (bench/RESULTS.md).
  knownMiss: number;
  blocked: number;
  falsePositives: number;
}

export const benchRows = (r: BenchReport): BenchRow[] =>
  r.suites.map((s) => ({
    suite: s.suite,
    cases: s.cases,
    detected: s.detected,
    knownMiss: s.known_miss,
    blocked: s.blocked,
    falsePositives: s.false_positives,
  }));
