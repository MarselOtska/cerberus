// The three jobs and what flows between them, as a data-driven SVG (S19b).
// Built in-house: no motion library. Particles move along each edge with CSS
// offset-path and are hidden under prefers-reduced-motion (app/global.css).
// Two orientations, so the text stays legible on a phone.
import { useId } from 'react';

interface Job {
  name: string;
  holds: string;
  does: string;
}

interface Flow {
  from: number;
  to: number;
  // What the job downloads from the other's artifact: a file or, ending in
  // a slash, a directory (.github/workflows/review.yml).
  label: string[];
}

const jobs: Job[] = [
  { name: 'Analyze', holds: 'no secrets', does: 'rules and scanners' },
  { name: 'Reason', holds: 'model key only', does: 'one model call' },
  { name: 'Report', holds: 'write token only', does: 'comment and check' },
];

const flows: Flow[] = [
  { from: 0, to: 1, label: ['pack.json'] },
  { from: 1, to: 2, label: ['model.json'] },
  { from: 0, to: 2, label: ['trace/', 'pack.json'] },
];

type Orientation = 'row' | 'column';

const W = 180;
const H = 96;
const STEP = { row: 290, column: 190 } as const;
const VIEW = { row: '0 -4 760 260', column: '-4 -4 340 600' } as const;

const box = (o: Orientation, i: number) => (o === 'row' ? { x: i * STEP.row, y: 0 } : { x: 0, y: i * STEP.column });

// edge returns the path a flow follows and where its label sits.
function edge(o: Orientation, f: Flow): { d: string; lx: number; ly: number; anchor: 'middle' | 'start' } {
  const a = box(o, f.from);
  const b = box(o, f.to);
  if (o === 'row') {
    if (f.to - f.from === 1) {
      const y = a.y + H / 2;
      return { d: `M${a.x + W} ${y} L${b.x} ${y}`, lx: (a.x + W + b.x) / 2, ly: y - 10, anchor: 'middle' };
    }
    const x1 = a.x + W / 2;
    const x2 = b.x + W / 2;
    const y = a.y + H;
    return { d: `M${x1} ${y} C${x1} ${y + 130} ${x2} ${y + 130} ${x2} ${y}`, lx: (x1 + x2) / 2, ly: y + 86, anchor: 'middle' };
  }
  if (f.to - f.from === 1) {
    const x = a.x + W / 2;
    return { d: `M${x} ${a.y + H} L${x} ${b.y}`, lx: x + 10, ly: (a.y + H + b.y) / 2 + 4, anchor: 'start' };
  }
  const x = a.x + W;
  const y1 = a.y + H / 2;
  const y2 = b.y + H / 2;
  return { d: `M${x} ${y1} C${x + 170} ${y1} ${x + 170} ${y2} ${x} ${y2}`, lx: x + 14, ly: (y1 + y2) / 2 + 4, anchor: 'start' };
}

function Diagram({ orientation: o, className }: { orientation: Orientation; className: string }) {
  const id = useId();
  return (
    <svg viewBox={VIEW[o]} className={className} role="img" aria-labelledby={`${id}-t ${id}-d`}>
      <title id={`${id}-t`}>The three jobs of a Cerberus review</title>
      <desc id={`${id}-d`}>
        {jobs.map((j) => `${j.name} holds ${j.holds} and runs ${j.does}.`).join(' ')}{' '}
        {flows.map((f) => `${jobs[f.from]?.name} passes ${f.label.join(' and ')} to ${jobs[f.to]?.name}.`).join(' ')}
      </desc>
      <defs>
        <marker id={`${id}-arrow`} viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto">
          <path d="M0 0 L10 5 L0 10 z" className="fill-muted-text" />
        </marker>
      </defs>
      {flows.map((f, i) => {
        const e = edge(o, f);
        return (
          <g key={f.label.join()}>
            <path d={e.d} fill="none" strokeWidth={1} className="stroke-muted-text" markerEnd={`url(#${id}-arrow)`} />
            <circle r={4} className="jobs-particle fill-coral" style={{ offsetPath: `path('${e.d}')`, animationDelay: `${i * 0.8}s` }} />
            <text x={e.lx} y={e.ly} textAnchor={e.anchor} className="fill-secondary-text font-mono text-[12px]">
              {(o === 'row' ? [f.label.join(', ')] : f.label).map((l, k, all) => (
                <tspan key={l} x={e.lx} dy={k === 0 ? -(all.length - 1) * 8 : 16}>
                  {l}
                </tspan>
              ))}
            </text>
          </g>
        );
      })}
      {jobs.map((j, i) => {
        const { x, y } = box(o, i);
        return (
          <g key={j.name}>
            <rect x={x} y={y} width={W} height={H} rx={10} strokeWidth={1.5} className="fill-panel-top stroke-white/10" />
            <text x={x + 16} y={y + 32} className="fill-white text-[18px] font-medium">
              {j.name}
            </text>
            <text x={x + 16} y={y + 56} className="fill-coral font-mono text-[12px] uppercase tracking-[0.08em]">
              {j.holds}
            </text>
            <text x={x + 16} y={y + 78} className="fill-secondary-text text-[13px]">
              {j.does}
            </text>
          </g>
        );
      })}
    </svg>
  );
}

export function JobsDiagram() {
  return (
    <figure className="mx-auto w-full max-w-3xl px-2 py-8 sm:px-8">
      <Diagram orientation="row" className="hidden h-auto w-full sm:block" />
      <Diagram orientation="column" className="mx-auto h-auto w-full max-w-xs sm:hidden" />
    </figure>
  );
}
