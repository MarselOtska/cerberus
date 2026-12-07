// The site's one Open Graph image (S19b). next/og ships its own font, so the
// image loads nothing from another origin.
import { ImageResponse } from 'next/og';

export const alt = 'Cerberus: a security gate for pull requests in repositories that coding agents work on.';
export const size = { width: 1200, height: 630 };
export const contentType = 'image/png';

const jobs = [
  ['Analyze', 'no secrets'],
  ['Reason', 'model key only'],
  ['Report', 'write token only'],
] as const;

export default function Image() {
  return new ImageResponse(
    (
      <div
        style={{
          width: '100%',
          height: '100%',
          display: 'flex',
          flexDirection: 'column',
          justifyContent: 'space-between',
          padding: 72,
          background: '#0a0a0a',
          color: '#fafafa',
        }}
      >
        <div style={{ display: 'flex', flexDirection: 'column' }}>
          <div style={{ fontSize: 40, color: '#a3a3a3' }}>Cerberus</div>
          <div style={{ fontSize: 60, fontWeight: 700, lineHeight: 1.15, marginTop: 24 }}>
            A security gate for pull requests in repositories that coding agents work on.
          </div>
        </div>
        <div style={{ display: 'flex', gap: 24 }}>
          {jobs.map(([name, holds]) => (
            <div
              key={name}
              style={{
                display: 'flex',
                flexDirection: 'column',
                flex: 1,
                padding: 24,
                border: '2px solid #404040',
                borderRadius: 16,
              }}
            >
              <div style={{ fontSize: 34, fontWeight: 700 }}>{name}</div>
              <div style={{ fontSize: 26, color: '#a3a3a3', marginTop: 8 }}>{holds}</div>
            </div>
          ))}
        </div>
      </div>
    ),
    size,
  );
}
