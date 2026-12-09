// The site's signature artwork: parallel blades of crimson light sloping down
// to the right, with a blurred glow, cool edge glints and film grain, faded
// into the canvas at every edge. Pure SVG, decorative, no motion. The hero
// shows all of it; the footer shows only its upper peaks.
import { useId } from 'react';

interface Blade {
  x: number; // left of the blade's top edge
  y: number;
  w: number; // width of the top edge
  len: number; // how far it runs down and to the right
  hot: number; // 0..1, how bright its lit end is
}

// Each blade is a parallelogram at 45 degrees; lengths and offsets vary so
// they read as a sculpture, not a pattern.
const blades: Blade[] = [
  { x: 40, y: -80, w: 70, len: 560, hot: 0.5 },
  { x: 170, y: -140, w: 110, len: 740, hot: 0.9 },
  { x: 330, y: -50, w: 60, len: 600, hot: 0.7 },
  { x: 440, y: -170, w: 130, len: 800, hot: 1 },
  { x: 620, y: -30, w: 80, len: 560, hot: 0.65 },
  { x: 740, y: -120, w: 100, len: 640, hot: 0.85 },
  { x: 900, y: -40, w: 55, len: 460, hot: 0.45 },
];

const points = (b: Blade) => `${b.x},${b.y} ${b.x + b.w},${b.y} ${b.x + b.w + b.len},${b.y + b.len} ${b.x + b.len},${b.y + b.len}`;

// Dark wedges that cut the blades, so light and shadow alternate.
const occluders = ['120,280 500,280 320,660', '520,140 860,140 700,540', '780,340 1120,340 960,700'];

export function LightSculpture({ className, dim = false }: { className?: string; dim?: boolean }) {
  const id = useId();
  const g = (n: number) => `${id}-g${n}`;
  return (
    <svg
      viewBox="0 0 1200 700"
      preserveAspectRatio="xMidYMid slice"
      className={className}
      // The element's own edges fade too, so no straight cut shows on a wide screen.
      style={{ maskImage: 'radial-gradient(ellipse 50% 50% at 50% 50%, #000 55%, transparent 100%)' }}
      aria-hidden="true"
      focusable="false"
    >
      <defs>
        {blades.map((b, i) => (
          <linearGradient key={i} id={g(i)} x1="0" y1="0" x2="1" y2="1">
            <stop offset="0%" stopColor="#07080a" />
            <stop offset="45%" stopColor="#3d0710" />
            <stop offset="78%" stopColor="#b3121f" stopOpacity={b.hot} />
            <stop offset="100%" stopColor="#ff3b47" stopOpacity={b.hot} />
          </linearGradient>
        ))}
        <filter id={`${id}-blur`} x="-20%" y="-20%" width="140%" height="140%">
          <feGaussianBlur stdDeviation="26" />
        </filter>
        <filter id={`${id}-grain`}>
          <feTurbulence type="fractalNoise" baseFrequency="0.9" numOctaves="2" stitchTiles="stitch" />
          <feColorMatrix values="0 0 0 0 1  0 0 0 0 1  0 0 0 0 1  0 0 0 0.5 0" />
        </filter>
        {/* Fades every edge into the canvas. */}
        <radialGradient id={`${id}-fade`} cx="50%" cy="45%" r="60%">
          <stop offset="55%" stopColor="#fff" />
          <stop offset="100%" stopColor="#000" />
        </radialGradient>
        <mask id={`${id}-mask`}>
          <rect width="1200" height="700" fill={`url(#${id}-fade)`} />
        </mask>
      </defs>
      <g mask={`url(#${id}-mask)`} opacity={dim ? 0.55 : 1}>
        {/* The glow: the same blades, blurred, underneath. */}
        <g filter={`url(#${id}-blur)`} opacity={0.8}>
          {blades.map((b, i) => (
            <polygon key={i} points={points(b)} fill={`url(#${g(i)})`} />
          ))}
        </g>
        {blades.map((b, i) => (
          <polygon key={i} points={points(b)} fill={`url(#${g(i)})`} />
        ))}
        {occluders.map((p) => (
          <polygon key={p} points={p} fill="#07080a" opacity={0.72} />
        ))}
        {/* Thin cool glints along the blades' lit edges. */}
        {blades
          .filter((b) => b.hot > 0.6)
          .map((b, i) => (
            <line
              key={i}
              x1={b.x + b.w + b.len * 0.55}
              y1={b.y + b.len * 0.55}
              x2={b.x + b.w + b.len}
              y2={b.y + b.len}
              stroke="#dbe4ff"
              strokeOpacity={0.22}
              strokeWidth={1}
            />
          ))}
        <rect width="1200" height="700" filter={`url(#${id}-grain)`} opacity={0.07} />
      </g>
    </svg>
  );
}
