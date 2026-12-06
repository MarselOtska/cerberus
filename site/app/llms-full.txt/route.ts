import { pageMarkdown } from '@/lib/page-markdown';
import { allDocs } from '@/lib/source';

export function GET(): Response {
  const body = allDocs()
    .map((d) => `${pageMarkdown(d).trim()}\n\nURL: ${d.url}\n`)
    .join('\n---\n\n');
  return new Response(body, { headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
}
