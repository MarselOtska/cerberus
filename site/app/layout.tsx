import './global.css';
import { RootProvider } from 'fumadocs-ui/provider/next';
import type { Metadata } from 'next';
import { siteURL } from '@/lib/source';
import { Geist_Mono, Inter, JetBrains_Mono } from 'next/font/google';
import { headers } from 'next/headers';
import type { ReactNode } from 'react';

// next/font downloads the fonts at build time and serves them from this site,
// so a page still loads nothing from another host (font-src 'self').
const inter = Inter({ subsets: ['latin'], variable: '--font-inter', display: 'swap' });
const geistMono = Geist_Mono({ subsets: ['latin'], variable: '--font-geist-mono', display: 'swap' });
const jetbrainsMono = JetBrains_Mono({ subsets: ['latin'], weight: '500', variable: '--font-jetbrains-mono', display: 'swap' });

export const metadata: Metadata = {
  metadataBase: new URL(siteURL),
  alternates: { canonical: '/' },
  title: { default: 'Cerberus', template: '%s | Cerberus' },
  description: 'A security gate for pull requests in repositories that coding agents work on.',
  authors: [{ name: 'Marsel Otska', url: 'https://github.com/MarselOtska' }],
  creator: 'Marsel Otska',
};

export default async function Layout({ children }: { children: ReactNode }) {
  // proxy.ts sets a fresh nonce per request; next-themes' inline script needs it.
  const nonce = (await headers()).get('x-nonce') ?? undefined;
  return (
    <html lang="en" className={`${inter.variable} ${geistMono.variable} ${jetbrainsMono.variable}`} suppressHydrationWarning>
      <body className="flex min-h-screen flex-col">
        {/* The design is one dark stage; the docs follow it, so there is no light theme. */}
        <RootProvider theme={{ nonce, forcedTheme: 'dark', defaultTheme: 'dark' }}>{children}</RootProvider>
      </body>
    </html>
  );
}
