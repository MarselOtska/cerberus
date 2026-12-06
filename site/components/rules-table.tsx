import Link from 'next/link';
import type { RuleDoc } from '@/lib/contract';

export function RulesTable({ rules }: { rules: RuleDoc[] }) {
  return (
    <table>
      <caption className="sr-only">Rules</caption>
      <thead>
        <tr>
          <th scope="col">Rule</th>
          <th scope="col">Finds</th>
          <th scope="col">Severity</th>
          <th scope="col">Stage</th>
        </tr>
      </thead>
      <tbody>
        {rules.map((r) => (
          <tr key={r.id}>
            <td className="whitespace-nowrap">
              <Link href={`/docs/rules/${r.id}`}>{r.id}</Link>
            </td>
            <td>{r.title}</td>
            <td>{r.severities.join(', ')}</td>
            <td>{r.stage}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
