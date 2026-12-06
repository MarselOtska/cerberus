// Fumadocs' built-in search, in process: no search service, no third party.
import { createSearchAPI } from 'fumadocs-core/search/server';
import { allDocs } from '@/lib/source';
import { pageMarkdown } from '@/lib/page-markdown';

export const { GET } = createSearchAPI('simple', {
  indexes: () =>
    allDocs().map((d) => ({
      title: d.title,
      description: d.description,
      url: d.url,
      content: pageMarkdown(d),
      keywords: d.rule ? `${d.rule.id} ${d.rule.category}` : undefined,
    })),
});
