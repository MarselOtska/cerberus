import { createMarkdownRenderer } from 'fumadocs-core/content/md';
import { remarkGfm, remarkHeading } from 'fumadocs-core/mdx-plugins';
import defaultMdxComponents from 'fumadocs-ui/mdx';

// Raw HTML in the markdown is dropped (remark-rehype's default), so a page
// renders only markdown, never markup it carries.
const renderer = createMarkdownRenderer({ remarkPlugins: [remarkGfm, remarkHeading] });

export function Markdown({ children }: { children: string }) {
  return <renderer.MarkdownServer components={defaultMdxComponents}>{children}</renderer.MarkdownServer>;
}
