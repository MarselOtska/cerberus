import path from 'node:path';
import type { NextConfig } from 'next';

// The CSP is set per request in proxy.ts, since it carries a nonce. These
// headers are the same on every response.
const securityHeaders = [
  { key: 'X-Content-Type-Options', value: 'nosniff' },
  { key: 'X-Frame-Options', value: 'DENY' },
  { key: 'Referrer-Policy', value: 'no-referrer' },
  { key: 'Strict-Transport-Security', value: 'max-age=63072000; includeSubDomains' },
  { key: 'Cross-Origin-Opener-Policy', value: 'same-origin' },
  { key: 'Cross-Origin-Resource-Policy', value: 'same-origin' },
  {
    key: 'Permissions-Policy',
    value: 'camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()',
  },
];

const config: NextConfig = {
  reactStrictMode: true,
  poweredByHeader: false,
  images: { unoptimized: true },
  // The pages read docs/, internal/rules/doc/ and bench/results/ from the
  // repository at request time (D14), so a deployment traces from the root.
  outputFileTracingRoot: path.join(import.meta.dirname, '..'),
  outputFileTracingIncludes: {
    '/**': [
      '../docs/*.md',
      '../docs/adr/*.md',
      '../internal/rules/doc/*.md',
      '../bench/results/*.json',
      './content/*.md',
      './schema/*.json',
      './public/schema/*.json',
    ],
  },
  async headers() {
    return [{ source: '/:path*', headers: securityHeaders }];
  },
};

export default config;
