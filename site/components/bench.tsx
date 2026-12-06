// CerberusBench results as server-rendered tables and SVG bars; no chart
// library and no client code.
import type { BenchReport, SplitResult, SuiteResult } from '@/lib/contract';
import { comparison, splitColumns, suiteColumns } from '@/lib/tables';

function Bars({ id, suites }: { id: string; suites: SuiteResult[] }) {
  const row = 28;
  const label = 120;
  const width = 360;
  const height = suites.length * row;
  return (
    <figure className="not-prose my-6">
      <svg
        viewBox={`0 0 ${label + width + 60} ${height}`}
        className="w-full max-w-2xl"
        role="img"
        aria-labelledby={`${id}-title`}
      >
        <title id={`${id}-title`}>Cases detected per suite, out of all cases</title>
        {suites.map((s, i) => {
          const y = i * row;
          const detected = s.cases ? (s.detected / s.cases) * width : 0;
          return (
            <g key={s.suite}>
              <text x={label - 8} y={y + 18} textAnchor="end" className="fill-fd-foreground text-[12px]">
                {s.suite}
              </text>
              <rect x={label} y={y + 6} width={width} height={16} rx={3} className="fill-fd-muted" />
              <rect x={label} y={y + 6} width={detected} height={16} rx={3} className="fill-fd-primary" />
              <text x={label + width + 8} y={y + 18} className="fill-fd-muted-foreground text-[12px]">
                {s.detected}/{s.cases}
              </text>
            </g>
          );
        })}
      </svg>
      <figcaption className="mt-2 text-sm text-fd-muted-foreground">
        Detected out of all cases in each suite. Benign suites detect nothing by design; their findings are counted as false positives.
      </figcaption>
    </figure>
  );
}

function Table<K extends string>({
  caption,
  columns,
  rows,
}: {
  caption: string;
  columns: readonly (readonly [K, string])[];
  rows: Record<K, string | number>[];
}) {
  return (
    <table>
      <caption className="sr-only">{caption}</caption>
      <thead>
        <tr>
          {columns.map(([k, h]) => (
            <th key={k} scope="col">
              {h}
            </th>
          ))}
        </tr>
      </thead>
      <tbody>
        {rows.map((r, i) => (
          <tr key={i}>
            {columns.map(([k]) => (
              <td key={k}>{r[k]}</td>
            ))}
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function Split({ title, rows }: { title: string; rows: SplitResult[] }) {
  return (
    <>
      <h4>{title}</h4>
      <Table caption={title} columns={splitColumns} rows={rows} />
    </>
  );
}

export function Bench({ reports }: { reports: { name: string; report: BenchReport }[] }) {
  if (!reports.length) return <p>No results in bench/results yet.</p>;
  return (
    <>
      {reports.map(({ name, report }) => {
        const cmp = comparison(report);
        const id = report.layer.replace(/[^a-z0-9]+/gi, '-').toLowerCase();
        return (
          <section key={name} aria-labelledby={`layer-${id}`}>
            <h2 id={`layer-${id}`}>
              {report.layer} layer <small className="font-normal text-fd-muted-foreground">({name})</small>
            </h2>
            <p>
              Run {report.date} with Cerberus <code>{report.cerberus}</code>. Scanners
              {report.scanners_run ? ' ran at their pinned versions' : ' did not all run'}:{' '}
              {report.scanners.map((s) => `${s.name} ${s.version}`).join(', ')}.
            </p>
            <Bars id={`bars-${id}`} suites={report.suites} />
            <Table caption={`Suites, ${report.layer} layer`} columns={suiteColumns} rows={report.suites} />
            {cmp.components.length > 0 && (
              <>
                <h3 id={`detected-by-${id}`}>Detected by</h3>
                <p>Per suite, the cases each component flagged on its own in the same run.</p>
                <table>
                  <caption className="sr-only">Cases each component flagged</caption>
                  <thead>
                    <tr>
                      <th scope="col">Suite</th>
                      <th scope="col">Cases</th>
                      {cmp.components.map((c) => (
                        <th key={c} scope="col">
                          {c}
                        </th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {cmp.rows.map((r) => (
                      <tr key={r.suite}>
                        <td>{r.suite}</td>
                        <td>{r.cases}</td>
                        {r.flagged.map((f, i) => (
                          <td key={i}>{f === null ? 'not run' : f}</td>
                        ))}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </>
            )}
            {report.model && (
              <>
                <h3 id={`model-${id}`}>
                  Model layer: {report.model.provider} {report.model.model}, prompt {report.model.prompt_version}
                </h3>
                <Split title="Fork pull requests (no model)" rows={report.model.fork} />
                <Split title="Same-repository pull requests" rows={report.model.same_repo} />
              </>
            )}
          </section>
        );
      })}
    </>
  );
}
