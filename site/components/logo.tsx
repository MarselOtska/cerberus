// The Cerberus mark: three dog heads in profile, red figures on black, after
// Greek red-figure pottery. The same drawing as app/icon.svg, without its tile.
const head =
  'M0 24 L1.5 11 L5 5 L9 -3 L12 4.5 L16 5 L20 7.5 L29 9.5 L29.5 12 L21 12.5 L27 15 L26 16.5 L17.5 16 L12 19 L10.5 24 Z';

export function Logo({ className = 'size-7' }: { className?: string }) {
  return (
    <svg viewBox="4 4 56 56" className={className} aria-hidden="true" focusable="false">
      <g transform="translate(5 7) scale(1.1)">
        {[0, 1, 2].map((i) => (
          <g key={i} transform={`translate(${i * 8} ${i * 13})`}>
            <path d={head} fill="#ff6363" stroke="#0a0a0a" strokeWidth={2.2} strokeLinejoin="round" paintOrder="stroke" />
            <circle cx={14.5} cy={8.5} r={1.4} fill="#0a0a0a" />
          </g>
        ))}
      </g>
    </svg>
  );
}
