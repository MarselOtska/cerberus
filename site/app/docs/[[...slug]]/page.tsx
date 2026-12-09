import { getTableOfContents } from 'fumadocs-core/content/toc';
import { DocsBody, DocsDescription, DocsPage, DocsTitle } from 'fumadocs-ui/layouts/docs/page';
import type { Metadata } from 'next';
import { notFound } from 'next/navigation';
import { Bench } from '@/components/bench';
import { ConfigTable } from '@/components/config-table';
import { Markdown } from '@/components/markdown';
import { RuleMeta } from '@/components/rule-meta';
import { RulesTable } from '@/components/rules-table';
import { benchReports, configSchema, getDoc, rawURL, repoURL, rulesCatalogue, type Doc } from '@/lib/source';

type Props = { params: Promise<{ slug?: string[] }> };

function Generated({ doc }: { doc: Doc }) {
  switch (doc.kind) {
    case 'rules':
      return <RulesTable rules={rulesCatalogue()} />;
    case 'config':
      return <ConfigTable schema={configSchema()} />;
    case 'bench':
      return <Bench reports={benchReports()} />;
    case 'rule':
    case 'markdown':
      return null;
  }
}

export default async function Page({ params }: Props) {
  const doc = getDoc((await params).slug);
  if (!doc) notFound();

  return (
    <DocsPage toc={getTableOfContents(doc.body)}>
      <DocsTitle>{doc.title}</DocsTitle>
      {doc.kind !== 'rule' && doc.kind !== 'markdown' && <DocsDescription>{doc.description}</DocsDescription>}
      <DocsBody>
        {doc.rule && <RuleMeta rule={doc.rule} />}
        <Markdown>{doc.body}</Markdown>
        <Generated doc={doc} />
        <p className="text-sm text-fd-muted-foreground">
          Source: <a href={`${repoURL}/blob/main/${doc.source}`}>{doc.source}</a>. As markdown:{' '}
          <a href={rawURL(doc)}>{rawURL(doc)}</a>.
        </p>
      </DocsBody>
    </DocsPage>
  );
}

export async function generateMetadata({ params }: Props): Promise<Metadata> {
  const doc = getDoc((await params).slug);
  if (!doc) notFound();
  return { title: doc.title, description: doc.description, alternates: { canonical: doc.url } };
}
