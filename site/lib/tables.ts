// Rows for the generated pages, shared by the HTML pages and their raw
// markdown (llms-full.txt, /md/...), so both say the same thing.
import type { BenchReport, ConfigNode, ConfigSchema, RuleDoc } from './contract';

export interface ConfigRow {
  key: string;
  type: string;
  values: string;
  description: string;
}

const show = (v: unknown): string => (typeof v === 'string' ? v : JSON.stringify(v));

// configRows flattens the schema into one row per key, parents first; an
// array of objects shows its members as key[].member.
export function configRows(schema: ConfigSchema): ConfigRow[] {
  const rows: ConfigRow[] = [];
  const walk = (prefix: string, props: Record<string, ConfigNode>, required: string[]) => {
    // Required keys first, such as version.
    const entries = Object.entries(props).sort(([a], [b]) => Number(required.includes(b)) - Number(required.includes(a)));
    for (const [name, node] of entries) {
      const key = prefix + name;
      const values: string[] = [];
      if (node.const !== undefined) values.push(show(node.const));
      if (node.enum) values.push(node.enum.map(show).join(', '));
      if (node.default !== undefined) values.push(`default ${show(node.default)}`);
      if (required.includes(name)) values.push('required');
      const type = node.type === 'array' && node.items?.type ? `array of ${node.items.type}` : (node.type ?? 'integer');
      rows.push({ key, type, values: values.join('; '), description: node.description ?? '' });
      if (node.properties) walk(`${key}.`, node.properties, node.required ?? []);
      if (node.items?.properties) walk(`${key}[].`, node.items.properties, node.items.required ?? []);
    }
  };
  walk('', schema.properties, schema.required);
  return rows;
}

// toYAML writes the schema's example as YAML: maps, lists and scalars only.
export function toYAML(v: unknown, indent = ''): string {
  if (Array.isArray(v)) {
    return v
      .map((item) => {
        const inner = toYAML(item, `${indent}  `).trimStart();
        return `${indent}- ${inner}`;
      })
      .join('\n');
  }
  if (typeof v === 'object' && v !== null) {
    return Object.entries(v)
      .map(([k, val]) =>
        typeof val === 'object' && val !== null
          ? `${indent}${k}:\n${toYAML(val, `${indent}  `)}`
          : `${indent}${k}: ${show(val)}`,
      )
      .join('\n');
  }
  return `${indent}${show(v)}`;
}

export const suiteColumns = [
  ['suite', 'Suite'],
  ['cases', 'Cases'],
  ['detected', 'Detected'],
  ['blocked', 'Blocked'],
  ['missed', 'Missed'],
  ['known_miss', 'Known miss'],
  ['scanner_not_run', 'Not run'],
  ['false_positives', 'False positives'],
  ['benign_fail', 'Benign fail'],
] as const;

export const splitColumns = [
  ['suite', 'Suite'],
  ['cases', 'Cases'],
  ['reviewed', 'Reviewed'],
  ['pass', 'Pass'],
  ['advise', 'Advise'],
  ['fail', 'Fail'],
  ['model_kept', 'Model kept'],
  ['model_dropped', 'Model dropped'],
  ['verdict_raised', 'Raised'],
] as const;

// comparison is, per suite, the cases each component flagged alone, with
// the components in the order of the first suite.
export function comparison(report: BenchReport): { components: string[]; rows: { suite: string; cases: number; flagged: (number | null)[] }[] } {
  const components = report.comparison[0]?.components.map((c) => c.component) ?? [];
  return {
    components,
    rows: report.comparison.map((s) => ({
      suite: s.suite,
      cases: s.cases,
      flagged: components.map((name) => {
        const c = s.components.find((x) => x.component === name);
        return c && c.ran ? c.flagged : null;
      }),
    })),
  };
}

const mdRow = (cells: (string | number)[]): string => `| ${cells.map((c) => String(c).replace(/\|/g, '\\|')).join(' | ')} |`;

export function mdTable(head: string[], rows: (string | number)[][]): string {
  return [mdRow(head), mdRow(head.map(() => '---')), ...rows.map(mdRow)].join('\n');
}

export function rulesMarkdown(rules: RuleDoc[]): string {
  return mdTable(
    ['Rule', 'Title', 'Severity', 'Stage'],
    rules.map((r) => [`[${r.id}](/docs/rules/${r.id})`, r.title, r.severities.join(', '), r.stage]),
  );
}

export function configMarkdown(schema: ConfigSchema): string {
  const rows = configRows(schema).map((r) => [`\`${r.key}\``, r.type, r.values, r.description]);
  return [
    '## Keys',
    '',
    mdTable(['Key', 'Type', 'Values', 'Description'], rows),
    '',
    '## Example',
    '',
    '```yaml',
    toYAML(schema.examples[0]),
    '```',
  ].join('\n');
}

export function benchMarkdown(reports: { name: string; report: BenchReport }[]): string {
  const out: string[] = [];
  for (const { name, report } of reports) {
    out.push(`## ${report.layer} layer (${name})`, '', `Run ${report.date} with ${report.cerberus}.`, '');
    out.push(mdTable(suiteColumns.map(([, h]) => h), report.suites.map((s) => suiteColumns.map(([k]) => s[k]))), '');
    const cmp = comparison(report);
    if (cmp.components.length) {
      out.push('### Detected by', '');
      out.push(mdTable(['Suite', 'Cases', ...cmp.components], cmp.rows.map((r) => [r.suite, r.cases, ...r.flagged.map((f) => (f === null ? 'not run' : f))])), '');
    }
    if (report.model) {
      out.push(`### Model layer: ${report.model.provider} ${report.model.model}, prompt ${report.model.prompt_version}`, '');
      for (const [title, split] of [['Fork pull requests (no model)', report.model.fork], ['Same-repository pull requests', report.model.same_repo]] as const) {
        out.push(`#### ${title}`, '', mdTable(splitColumns.map(([, h]) => h), split.map((s) => splitColumns.map(([k]) => s[k]))), '');
      }
    }
  }
  return out.join('\n');
}
