import type { ConfigSchema } from '@/lib/contract';
import { configRows, toYAML } from '@/lib/tables';

export function ConfigTable({ schema }: { schema: ConfigSchema }) {
  return (
    <>
      <h2 id="keys">Keys</h2>
      <table>
        <caption className="sr-only">.cerberus.yaml keys</caption>
        <thead>
          <tr>
            <th scope="col">Key</th>
            <th scope="col">Type</th>
            <th scope="col">Values</th>
            <th scope="col">Description</th>
          </tr>
        </thead>
        <tbody>
          {configRows(schema).map((r) => (
            <tr key={r.key}>
              <td className="whitespace-nowrap">
                <code>{r.key}</code>
              </td>
              <td>{r.type}</td>
              <td>{r.values}</td>
              <td>{r.description}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <h2 id="example">Example</h2>
      <p>Every key set, as the schema&apos;s example; a Go test checks that the parser accepts it.</p>
      <pre>
        <code>{toYAML(schema.examples[0])}</code>
      </pre>
    </>
  );
}
