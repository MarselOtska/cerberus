import { DocsLayout } from 'fumadocs-ui/layouts/docs';
import type { ReactNode } from 'react';
import { Logo } from '@/components/logo';
import { pageTree, repoURL } from '@/lib/source';

export default function Layout({ children }: { children: ReactNode }) {
  return (
    <DocsLayout tree={pageTree()} nav={{
        title: (
          <>
            <Logo className="size-6" />
            Cerberus
          </>
        ),
      }} githubUrl={repoURL} themeSwitch={{ enabled: false }}>
      {children}
    </DocsLayout>
  );
}
