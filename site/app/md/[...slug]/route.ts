// Every page as raw markdown, at /md/<slug>.md; a rule page is its source
// file, front matter included, as cerberus explain prints it.
import { pageMarkdown } from '@/lib/page-markdown';
import { getDoc, read } from '@/lib/source';

export async function GET(_req: Request, ctx: { params: Promise<{ slug: string[] }> }): Promise<Response> {
  const slug = [...(await ctx.params).slug];
  const last = slug.pop();
  if (!last?.endsWith('.md')) return new Response('Not found\n', { status: 404 });
  const name = last.slice(0, -3);
  const doc = getDoc(slug.length === 0 && name === 'index' ? [] : [...slug, name]);
  if (!doc) return new Response('Not found\n', { status: 404 });
  const body = doc.kind === 'rule' ? read(doc.source) : pageMarkdown(doc);
  return new Response(body, { headers: { 'Content-Type': 'text/markdown; charset=utf-8' } });
}
