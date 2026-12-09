import type { MetadataRoute } from 'next';
import { allDocs, siteURL } from '@/lib/source';

// The landing page and every docs page, from the same list the sidebar uses.
export default function sitemap(): MetadataRoute.Sitemap {
  return [{ url: siteURL }, ...allDocs().map((d) => ({ url: `${siteURL}${d.url}` }))];
}
