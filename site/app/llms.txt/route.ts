// llms.txt (https://llmstxt.org): an index of the docs as markdown.
import { docSections, rawURL } from '@/lib/source';

export function GET(): Response {
  const lines = [
    '# Cerberus',
    '',
    '> A security gate for pull requests in repositories that coding agents work on. Every page below is plain markdown; /llms-full.txt has them all in one file.',
    '',
  ];
  for (const s of docSections()) {
    lines.push(`## ${s.title}`, '');
    for (const d of s.docs) lines.push(`- [${d.title}](${rawURL(d)})${d.description ? `: ${d.description}` : ''}`);
    lines.push('');
  }
  return new Response(`${lines.join('\n').trimEnd()}\n`, {
    headers: { 'Content-Type': 'text/plain; charset=utf-8' },
  });
}
