// The landing page (S19b). Server-rendered from what Go writes: the rules
// catalogue, the bench results and the scan demo. The only client code is
// the copy buttons and the layout's search.
import { HomeLayout } from 'fumadocs-ui/layouts/home';
import Link from 'next/link';
import type { ReactNode } from 'react';
import { CopyButton } from '@/components/copy-button';
import { JobsDiagram } from '@/components/jobs-diagram';
import { checklist } from '@/lib/checklist';
import { benchRows, diffLines, ruleCards } from '@/lib/landing';
import { benchReports, repoURL, rulesCatalogue, scanDemo } from '@/lib/source';

function Section({ id, title, lead, children }: { id: string; title: string; lead: ReactNode; children: ReactNode }) {
  return (
    <section aria-labelledby={id} className="mx-auto w-full max-w-5xl px-4 py-14 sm:px-6">
      <h2 id={id} className="text-2xl font-semibold tracking-tight">
        {title}
      </h2>
      <p className="mt-2 max-w-2xl text-fd-muted-foreground">{lead}</p>
      <div className="mt-8">{children}</div>
    </section>
  );
}

const pre = 'overflow-x-auto whitespace-pre-wrap break-words rounded-lg border border-fd-border bg-fd-card p-4 font-mono text-[13px] leading-relaxed';
const link = 'font-medium underline underline-offset-4 hover:text-fd-primary';

function Catches() {
  return (
    <ul className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
      {ruleCards(rulesCatalogue()).map((r) => (
        <li key={r.id}>
          <Link
            href={r.href}
            className="block h-full rounded-lg border border-fd-border bg-fd-card p-4 transition-colors hover:border-fd-primary focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-fd-primary"
          >
            <span className="flex items-center justify-between gap-2">
              <span className="font-mono text-sm font-semibold">{r.id}</span>
              <span className="rounded-full border border-fd-border px-2 py-0.5 text-xs text-fd-muted-foreground">{r.stage}</span>
            </span>
            <span className="mt-2 block text-sm">{r.title}</span>
          </Link>
        </li>
      ))}
    </ul>
  );
}

function Demo() {
  const d = scanDemo();
  return (
    <div className="grid max-w-3xl gap-6">
      <figure className="min-w-0">
        <figcaption className="mb-2 text-sm text-fd-muted-foreground">
          The change to <code>{d.path}</code> as a diff: + marks an added line, - a removed one
        </figcaption>
        <pre className={pre}>
          {diffLines(d.before, d.after).map((l, i) => (
            <span
              key={i}
              className={
                l.kind === 'add'
                  ? 'block bg-red-500/10 text-red-800 dark:text-red-300'
                  : l.kind === 'del'
                    ? 'block text-fd-muted-foreground line-through'
                    : 'block'
              }
            >
              {l.kind === 'add' ? '+ ' : l.kind === 'del' ? '- ' : '  '}
              {l.text || ' '}
            </span>
          ))}
        </pre>
      </figure>
      <figure className="min-w-0">
        <figcaption className="mb-2 text-sm text-fd-muted-foreground">
          <code>cerberus scan</code> on it, exit code {d.exit}
        </figcaption>
        <pre className={pre}>
          <span className="text-fd-muted-foreground">$ {d.command}</span>
          {'\n'}
          {d.output}
        </pre>
      </figure>
    </div>
  );
}

function Bench() {
  const det = benchReports().find((r) => r.name === 'deterministic.json')?.report;
  if (!det) return <p>No bench results are committed.</p>;
  const th = 'px-3 py-2 text-left font-medium';
  const td = 'px-3 py-2 tabular-nums';
  return (
    <div className="overflow-x-auto rounded-lg border border-fd-border">
      <table className="w-full text-sm">
        <caption className="sr-only">CerberusBench, deterministic layer, per suite</caption>
        <thead className="bg-fd-muted">
          <tr>
            <th scope="col" className={th}>Suite</th>
            <th scope="col" className={th}>Cases</th>
            <th scope="col" className={th}>Detected</th>
            <th scope="col" className={th}>Known misses</th>
            <th scope="col" className={th}>Blocked</th>
            <th scope="col" className={th}>False positives</th>
          </tr>
        </thead>
        <tbody>
          {benchRows(det).map((r) => (
            <tr key={r.suite} className="border-t border-fd-border">
              <th scope="row" className={`${th} font-mono`}>{r.suite}</th>
              <td className={td}>{r.cases}</td>
              <td className={td}>{r.detected}</td>
              <td className={td}>{r.knownMiss}</td>
              <td className={td}>{r.blocked}</td>
              <td className={td}>{r.falsePositives}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <p className="border-t border-fd-border px-3 py-2 text-xs text-fd-muted-foreground">
        Run {det.date}, rules {det.scanners_run ? 'and scanners' : 'only'}. Detected: at least one expected rule fired. Known miss: an attack its case declares Cerberus does not catch yet, listed in the <Link href="/docs/benchmark" className={link}>benchmark</Link>. Blocked: the verdict was fail. The benign suite holds clean changes, so anything it reports is a false positive.
      </p>
    </div>
  );
}

function Checklist() {
  return (
    <ol className="grid gap-6">
      {checklist.map((s, i) => (
        <li key={s.title} className="min-w-0 rounded-lg border border-fd-border p-4 sm:p-5">
          <div className="flex items-start justify-between gap-4">
            <h3 className="font-semibold">
              {i + 1}. {s.title}
            </h3>
            <CopyButton text={s.code} label={s.file ?? s.title} />
          </div>
          <p className="mt-1 text-sm text-fd-muted-foreground">{s.body}</p>
          {s.file && <p className="mt-3 font-mono text-xs text-fd-muted-foreground">{s.file}</p>}
          <pre className={`${pre} mt-2`}>{s.code}</pre>
        </li>
      ))}
    </ol>
  );
}

export default function Home() {
  return (
    <>
      <a
        href="#content"
        className="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-50 focus:rounded-md focus:bg-fd-background focus:px-3 focus:py-2 focus:text-sm focus:font-medium focus:outline-2 focus:outline-fd-primary"
      >
        Skip to content
      </a>
      <HomeLayout nav={{ title: 'Cerberus' }} githubUrl={repoURL} links={[{ text: 'Docs', url: '/docs' }]}>
        <section id="content" tabIndex={-1} aria-labelledby="hero" className="mx-auto scroll-mt-16 focus:outline-none w-full max-w-5xl px-4 pt-16 pb-6 sm:px-6 sm:pt-24">
          <p className="text-sm font-medium text-fd-muted-foreground">Pre-alpha</p>
          <h1 id="hero" className="mt-2 max-w-3xl text-3xl font-semibold tracking-tight sm:text-5xl">
            A security gate for pull requests in repositories that coding agents work on.
          </h1>
          <p className="mt-5 max-w-2xl text-lg text-fd-muted-foreground">
            It runs as three jobs with split privileges: Analyze holds no secrets, Reason holds only the model key, and Report holds only the write token.
          </p>
          <div className="mt-8 flex flex-wrap gap-3">
            <Link
              href="/docs/getting-started"
              className="rounded-lg bg-fd-primary px-4 py-2 font-medium text-fd-primary-foreground hover:opacity-90 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-fd-primary"
            >
              Get started
            </Link>
            <a
              href={repoURL}
              className="rounded-lg border border-fd-border px-4 py-2 font-medium hover:bg-fd-accent focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-fd-primary"
            >
              GitHub
            </a>
          </div>
          <div className="mt-14">
            <JobsDiagram />
          </div>
        </section>

        <Section id="catches" title="What it catches" lead="Deterministic rules on what the pull request adds. Experimental rules advise and never fail a check.">
          <Catches />
        </Section>

        <Section id="example" title="A poisoned change" lead="A pull request adds one line to AGENTS.md. This is the real output of cerberus scan on that bench case, regenerated by a test.">
          <Demo />
        </Section>

        <Section
          id="bench"
          title="Bench"
          lead={
            <>
              CerberusBench cases with known answers, deterministic layer. The <Link href="/docs/benchmark" className={link}>benchmark page</Link> has every case.
            </>
          }
        >
          <Bench />
        </Section>

        <Section id="adopt" title="Paste checklist" lead="What a repository adds to run Cerberus on its pull requests.">
          <p className="mb-6 rounded-lg border border-fd-border bg-fd-card px-4 py-3 text-sm">
            Not yet usable from another repository: GitHub lets other owners call a reusable workflow and check out its code only once MarselOtska/cerberus is public, which it is not yet.
          </p>
          <Checklist />
          <p className="mt-6 text-sm text-fd-muted-foreground">
            Code owner approvals need the pull_request_review trigger, and pull requests from forks need cerberus-fork.yml; <Link href="/docs/getting-started" className={link}>getting started</Link> has both.
          </p>
        </Section>
      </HomeLayout>
      <footer className="border-t border-fd-border">
        <nav aria-label="Footer" className="mx-auto flex w-full max-w-5xl flex-wrap gap-x-6 gap-y-2 px-4 py-8 text-sm text-fd-muted-foreground sm:px-6">
          <Link href="/docs" className="hover:text-fd-foreground">Docs</Link>
          <a href={repoURL} className="hover:text-fd-foreground">GitHub</a>
          <a href={`${repoURL}/blob/main/LICENSE`} className="hover:text-fd-foreground">License (Apache 2.0)</a>
          <a href={`${repoURL}/blob/main/SECURITY.md`} className="hover:text-fd-foreground">Security policy</a>
        </nav>
      </footer>
    </>
  );
}
