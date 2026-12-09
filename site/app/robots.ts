import type { MetadataRoute } from 'next';

// Every page is public documentation. A sitemap line needs the deployed URL,
// which ADR 0015 leaves open; add it here once the site has a domain.
export default function robots(): MetadataRoute.Robots {
  return { rules: { userAgent: '*', allow: '/' } };
}
