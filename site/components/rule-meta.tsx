import type { RuleDoc } from '@/lib/contract';

// Every stage the contract allows; a new stage fails typecheck here.
const stageText: Record<RuleDoc['stage'], string> = {
  stable: 'stable: a finding at or above fail_on fails the change',
  experimental: 'experimental: advises only, never fails a change',
};

export function RuleMeta({ rule }: { rule: RuleDoc }) {
  const rows: [string, string][] = [
    ['Severity', rule.severities.join(', ')],
    ['Category', rule.category],
    ['Stage', stageText[rule.stage]],
    ['Fix', rule.fix],
    ['Suppress', rule.suppress],
  ];
  if (rule.incidents.length) rows.push(['Incidents', rule.incidents.join('; ')]);
  return (
    <dl className="not-prose mb-8 grid grid-cols-[max-content_1fr] gap-x-4 gap-y-2 rounded-lg border p-4 text-sm">
      {rows.map(([k, v]) => (
        <div key={k} className="contents">
          <dt className="font-medium text-fd-muted-foreground">{k}</dt>
          <dd>{v}</dd>
        </div>
      ))}
    </dl>
  );
}
