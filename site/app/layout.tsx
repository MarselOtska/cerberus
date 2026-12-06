import './global.css';
import { RootProvider } from 'fumadocs-ui/provider/next';
import type { Metadata } from 'next';
import { headers } from 'next/headers';
import type { ReactNode } from 'react';

export const metadata: Metadata = {
  title: { default: 'Cerberus', template: '%s | Cerberus' },
  description: 'A security gate for pull requests in repositories that coding agents work on.',
};

export default async function Layout({ children }: { children: ReactNode }) {
  // proxy.ts sets a fresh nonce per request; next-themes' inline script needs it.
  const nonce = (await headers()).get('x-nonce') ?? undefined;
  return (
    <html lang="en" suppressHydrationWarning>
      <body className="flex min-h-screen flex-col">
        <RootProvider theme={{ nonce }}>{children}</RootProvider>
      </body>
    </html>
  );
}
