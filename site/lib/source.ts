// The docs, read from the repository at request time (D14, ADR 0015).
// site/content holds only the site's own prose; ADRs, the threat model and
// the rule pages are read from where the repository keeps them, never copied.
import path from 'node:path';
import type * as PageTree from 'fumadocs-core/page-tree';
import { listRepoDir, readRepoFile } from './repo-files';
import { BenchReport, ConfigSchema, RulesCatalogue, ScanDemo, type RuleDoc } from './contract';

export const repoURL = 'https://github.com/MarselOtska/cerberus';

// Where the site is deployed (Vercel). Canonical links and the sitemap use it.
export const siteURL = 'https://cerberus-liart.vercel.app';

// The site runs from site/, so the repository is its parent.
export const repoRoot = path.resolve(process.cwd(), '..');

// Every read goes through readRepoFile, which refuses symlinks and paths
// outside the directories the site renders. next.config.ts lists the files
// for a deployment (outputFileTracingIncludes).
export const read = (rel: string): string => readRepoFile(repoRoot, rel);

export type Kind = 'markdown' | 'rule' | 'rules' | 'bench' | 'config';

export interface Doc {
  slug: string[];
  url: string;
  title: string;
  description: string;
  kind: Kind;
  // The page's markdown without its front matter and first heading, with
  // repository links rewritten to the site or to GitHub.
  body: string;
  // The file the page is read from, from the repository root.
  source: string;
  rule?: RuleDoc;
}

export interface Section {
  title: string;
  docs: Doc[];
}

export function stripFrontMatter(md: string): { data: Record<string, string>; content: string } {
  const m = /^---\r?\n([\s\S]*?)\r?\n---\r?\n/.exec(md);
  if (!m || m[1] === undefined) return { data: {}, content: md };
  const data: Record<string, string> = {};
  for (const line of m[1].split('\n')) {
    const kv = /^([a-z_]+):\s*(.*)$/.exec(line);
    if (kv?.[1] && kv[2] !== undefined) data[kv[1]] = kv[2].replace(/^"(.*)"$/, '$1');
  }
  return { data, content: md.slice(m[0].length) };
}

// splitTitle takes the first "# " heading off a page and returns it.
export function splitTitle(md: string): { title: string; body: string } {
  const m = /^\s*# (.+)\r?\n/.exec(md);
  if (!m || m[1] === undefined) return { title: '', body: md };
  return { title: m[1].trim(), body: md.slice(m[0].length) };
}

// firstParagraph is the page's description: its first line of prose.
function firstParagraph(md: string): string {
  for (const block of md.split(/\r?\n\r?\n/)) {
    const t = block.trim();
    if (t && !/^[#>|`\-*<]/.test(t)) {
      const plain = t.replace(/\s+/g, ' ').replace(/\[([^\]]*)\]\([^)]*\)/g, '$1').replace(/[`*_]/g, '');
      return plain.length > 200 ? `${plain.slice(0, 197)}...` : plain;
    }
  }
  return '';
}

// rewriteLinks points a relative markdown link at the site page for that
// file, or at the file on GitHub. Absolute and in-page links stay.
export function rewriteLinks(md: string, source: string, urlFor: (repoPath: string) => string | undefined): string {
  return md.replace(/\]\(([^)\s]+)\)/g, (whole, target: string) => {
    if (/^([a-z]+:|#|\/)/i.test(target)) return whole;
    const [file = '', hash] = target.split('#');
    const resolved = path.posix.normalize(path.posix.join(path.posix.dirname(source), file));
    if (resolved.startsWith('..')) return whole;
    const url = urlFor(resolved) ?? `${repoURL}/blob/main/${resolved}`;
    return `](${url}${hash ? `#${hash}` : ''})`;
  });
}

function markdownDoc(slug: string[], source: string, fallbackTitle: string): Doc {
  const { content } = stripFrontMatter(read(source));
  const { title, body } = splitTitle(content);
  return {
    slug,
    url: urlOf(slug),
    title: title || fallbackTitle,
    description: firstParagraph(body),
    kind: 'markdown',
    body,
    source,
  };
}

function siteDoc(slug: string[], kind: Kind = 'markdown'): Doc {
  const source = `site/content/${slug.join('/') || 'index'}.md`;
  const { data, content } = stripFrontMatter(read(source));
  return {
    slug,
    url: urlOf(slug),
    title: data.title ?? slug.join('/'),
    description: data.description ?? firstParagraph(content),
    kind,
    body: content,
    source,
  };
}

const urlOf = (slug: string[]): string => ['/docs', ...slug].join('/');

export function rulesCatalogue(): RuleDoc[] {
  return RulesCatalogue.parse(JSON.parse(read('site/schema/rules.json')));
}

export function benchReports(): { name: string; report: BenchReport }[] {
  const present = listRepoDir(repoRoot, 'bench/results');
  return ['deterministic.json', 'model.json']
    .filter((f) => present.includes(f))
    .map((f) => ({ name: f, report: BenchReport.parse(JSON.parse(read(`bench/results/${f}`))) }));
}

export function scanDemo(): ScanDemo {
  return ScanDemo.parse(JSON.parse(read('site/schema/demo.json')));
}

export function configSchema(): ConfigSchema {
  return ConfigSchema.parse(JSON.parse(read('site/public/schema/cerberus.json')));
}

function ruleDoc(r: RuleDoc): Doc {
  const { content } = stripFrontMatter(read(r.source));
  const { body } = splitTitle(content);
  return {
    slug: ['rules', r.id],
    url: urlOf(['rules', r.id]),
    title: `${r.id}: ${r.title}`,
    description: firstParagraph(body),
    kind: 'rule',
    body,
    source: r.source,
    rule: r,
  };
}

function adrDocs(): Doc[] {
  return listRepoDir(repoRoot, 'docs/adr')
    .filter((f) => /^\d{4}-.*\.md$/.test(f))
    .sort()
    .map((f) => markdownDoc(['adr', f.slice(0, -3)], `docs/adr/${f}`, f));
}

function build(): Section[] {
  const rules = rulesCatalogue();
  const sections: Section[] = [
    {
      title: 'Start',
      docs: [siteDoc([]), siteDoc(['getting-started']), siteDoc(['configuration'], 'config')],
    },
    {
      title: 'Rules',
      docs: [siteDoc(['rules'], 'rules'), ...rules.map(ruleDoc)],
    },
    { title: 'Benchmark', docs: [siteDoc(['benchmark'], 'bench')] },
    {
      title: 'Security model',
      docs: [
        markdownDoc(['security', 'threat-model'], 'docs/threat-model.md', 'Threat model'),
        markdownDoc(['security', 'zero-egress'], 'docs/zero-egress.md', 'Zero egress'),
      ],
    },
    {
      title: 'Architecture decisions',
      docs: [markdownDoc(['adr'], 'docs/adr/README.md', 'Architecture decisions'), ...adrDocs()],
    },
  ];

  // Every page's source maps to its URL, so links between them stay on the site.
  const bySource = new Map<string, string>();
  for (const s of sections) for (const d of s.docs) bySource.set(d.source, d.url);
  for (const s of sections) {
    for (const d of s.docs) d.body = rewriteLinks(d.body, d.source, (p) => bySource.get(p));
  }
  return sections;
}

let cache: Section[] | undefined;

// In development every request reads the files again, so edits show up.
function sections(): Section[] {
  if (process.env.NODE_ENV === 'development') return build();
  cache ??= build();
  return cache;
}

export function docSections(): Section[] {
  return sections();
}

export function allDocs(): Doc[] {
  return sections().flatMap((s) => s.docs);
}

export function getDoc(slug: string[] | undefined): Doc | undefined {
  const key = (slug ?? []).join('/');
  return allDocs().find((d) => d.slug.join('/') === key);
}

export function pageTree(): PageTree.Root {
  return {
    name: 'Cerberus',
    children: sections().map((s): PageTree.Folder => {
      const [first, ...rest] = s.docs;
      const page = (d: Doc): PageTree.Item => ({ type: 'page', name: d.slug.length ? d.title : 'Overview', url: d.url });
      return {
        type: 'folder',
        name: s.title,
        defaultOpen: s.title !== 'Architecture decisions',
        index: first ? page(first) : undefined,
        children: rest.map((d) => ({
          ...page(d),
          // A rule's or an ADR's full title is long; the tree shows the ID.
          name: d.rule ? d.rule.id : d.slug[0] === 'adr' ? d.title.replace(/^(\d+)\.\s*/, '$1 ') : d.title,
        })),
      };
    }),
  };
}

// rawURL is where a page's markdown is served, for llms.txt and agents.
export const rawURL = (d: Doc): string => `/md/${d.slug.length ? d.slug.join('/') : 'index'}.md`;
