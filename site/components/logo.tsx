// The Cerberus mark: three dog heads turned about one center, a triskelion as
// on Greek coins and shields. The same drawing as app/icon.svg, without its tile.
const head = 'M-7 -5 L-8.5 -17 L-6 -26 L-2 -19.5 H2 L6 -26 L8.5 -17 L7 -5 L0 -1.5 Z';

export function Logo({ className = 'size-7' }: { className?: string }) {
  return (
    <svg viewBox="6 2 52 52" className={className} aria-hidden="true" focusable="false">
      <g transform="translate(32 34)">
        {[0, 120, 240].map((a) => (
          <g key={a} transform={`rotate(${a})`}>
            <path d={head} fill="#ff6363" stroke="#0a0a0a" strokeWidth={2} strokeLinejoin="round" paintOrder="stroke" />
            <circle cx={-3.2} cy={-13} r={1.6} fill="#0a0a0a" />
            <circle cx={3.2} cy={-13} r={1.6} fill="#0a0a0a" />
          </g>
        ))}
      </g>
    </svg>
  );
}
