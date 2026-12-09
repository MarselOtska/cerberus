import type { MetadataRoute } from 'next';
import { siteURL } from '@/lib/source';

// Every page is public documentation.
export default function robots(): MetadataRoute.Robots {
  return { rules: { userAgent: '*', allow: '/' }, sitemap: `${siteURL}/sitemap.xml` };
}
