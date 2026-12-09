// The landing page (S19b). Server-rendered from what Go writes: the rules
// catalogue, the bench results and the scan demo. The only client code is
// the copy buttons and the search button.
import Link from 'next/link';
import type { ReactNode } from 'react';
import { CopyButton } from '@/components/copy-button';
import { JobsDiagram } from '@/components/jobs-diagram';
import { LightSculpture } from '@/components/light-sculpture';
import { SearchButton } from '@/components/search-button';
import { checklist } from '@/lib/checklist';
import { benchRows, diffLines, ruleCards } from '@/lib/landing';
import { benchReports, repoURL, rulesCatalogue, scanDemo } from '@/lib/source';

const link = 'focus-ring rounded-sm text-white underline decoration-white/30 underline-offset-4 transition-colors hover:decoration-white';
const pane = 'overflow-x-auto whitespace-pre-wrap break-words font-mono text-[12.5px] leading-relaxed';

// A chapter opens with two short lines, white then gray, at the same size:
// contrast, not size, separates them.
function Chapter({ id, title, line, children }: { id: string; title: string; line: ReactNode; children: ReactNode }) {
  return (
    <section aria-labelledby={id} className="mx-auto w-full max-w-[1204px] px-6 py-24 sm:py-40">
      <div className="mx-auto max-w-[520px] text-center">
        <h2 id={id} className="text-[20px] leading-snug font-medium text-white">
          {title}
        </h2>
        <p className="text-[20px] leading-snug font-medium text-secondary-text">{line}</p>
      </div>
      <div className="mt-12 sm:mt-16">{children}</div>
    </section>
  );
}

function Logo() {
  return (
    <svg viewBox="0 0 32 32" className="size-6" aria-hidden="true">
      <path d="M16 5 7 8.5v7c0 5.6 3.8 9.6 9 11.5 5.2-1.9 9-5.9 9-11.5v-7L16 5z" fill="none" stroke="currentColor" strokeWidth={2.2} strokeLinejoin="round" />
      <path d="M12 16.2l2.8 2.8 5.2-5.6" fill="none" stroke="#ff6363" strokeWidth={2.2} strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

const navLinks = [
  { text: 'Docs', href: '/docs' },
  { text: 'Rules', href: '/docs/rules' },
  { text: 'Benchmark', href: '/docs/benchmark' },
  { text: 'Security', href: '/docs/security/threat-model' },
];

function Nav() {
  return (
    <div className="fixed inset-x-0 top-4 z-40 px-4">
      <nav aria-label="Main" className="glass mx-auto flex max-w-[1204px] items-center justify-between gap-4 rounded-2xl px-4 py-3 sm:px-6">
        <Link href="/" className="focus-ring flex items-center gap-2 rounded-md text-[15px] font-semibold text-white">
          <Logo />
          Cerberus
        </Link>
        <ul className="hidden items-center gap-7 text-sm text-secondary-text md:flex">
          {navLinks.map((l) => (
            <li key={l.href}>
              <Link href={l.href} className="focus-ring rounded-sm transition-colors duration-200 ease-in-out hover:text-white">
                {l.text}
              </Link>
            </li>
          ))}
        </ul>
        <div className="flex items-center gap-2">
          <SearchButton />
          <a href={repoURL} className="focus-ring hidden rounded-md px-2 text-sm text-secondary-text transition-colors hover:text-white sm:block">
            GitHub
          </a>
          <Link href="/docs/getting-started" className="key-button">
            Get started
          </Link>
        </div>
      </nav>
    </div>
  );
}

function Hero() {
  return (
    <section id="content" tabIndex={-1} aria-labelledby="hero" className="relative isolate overflow-hidden px-6 pt-40 pb-24 focus:outline-none sm:pt-52 sm:pb-36">
      <LightSculpture className="absolute top-0 left-1/2 -z-10 h-[760px] w-[1300px] max-w-none -translate-x-1/2 sm:h-[860px]" />
      <div className="mx-auto max-w-[540px] text-center">
        <p className="glass mx-auto inline-flex items-center gap-2 rounded-full px-3 py-1 font-mono text-xs text-secondary-text">
          <span className="size-1.5 rounded-full bg-coral" aria-hidden="true" />
          Pre-alpha, open source under Apache 2.0
        </p>
        <h1 id="hero" className="mt-8 text-[44px] leading-[1.1] font-semibold text-white sm:text-[64px]" style={{ fontFeatureSettings: '"liga" 0, "ss02", "ss08"' }}>
          Guard what your agents read.
        </h1>
        <p className="mt-8 text-[17px] leading-relaxed font-medium text-secondary-text">
          Cerberus reviews every pull request for poisoned agent files, hidden Unicode, unsafe workflows and new secrets, before an agent reads them.
        </p>
      </div>
      <div className="mt-24 flex flex-col items-center sm:mt-40">
        <div className="flex flex-wrap justify-center gap-3">
          <Link href="/docs/getting-started" className="key-button">
            Get started
          </Link>
          <a href={repoURL} className="ghost-button">
            View on GitHub
          </a>
        </div>
        <p className="mt-4 font-mono text-xs tracking-[0.017em] text-muted-text">Go 1.26.11 or later, Linux and macOS. Runs as a GitHub workflow or a CLI.</p>
        <p className="mt-2 flex gap-4 font-mono text-xs">
          <Link href="/docs/getting-started#install-the-cli" className="focus-ring rounded-sm text-secondary-text transition-colors hover:text-white">
            Install the CLI
          </Link>
          <Link href="/docs/security/threat-model" className="focus-ring rounded-sm text-secondary-text transition-colors hover:text-white">
            Read the threat model
          </Link>
        </p>
      </div>
    </section>
  );
}

function Demo() {
  const d = scanDemo();
  return (
    <div className="relative mx-auto max-w-[1100px]">
      <div aria-hidden="true" className="absolute inset-x-[10%] -top-10 -z-10 h-64 rounded-full bg-[#ff3b47]/15 blur-3xl" />
      <div className="demo-frame">
        <div className="grid overflow-hidden rounded-xl border border-white/5 bg-canvas md:grid-cols-2">
          <figure className="min-w-0 border-b border-white/5 md:border-r md:border-b-0">
            <figcaption className="flex items-center justify-between border-b border-white/5 px-4 py-3 font-mono text-xs text-muted-text">
              <span>{d.path}</span>
              <span>+ added, - removed</span>
            </figcaption>
            <pre className={`${pane} p-4`}>
              {diffLines(d.before, d.after).map((l, i) => (
                <span
                  key={i}
                  className={l.kind === 'add' ? '-mx-4 block bg-[#ff3b47]/12 px-4 text-[#ff9a9f]' : l.kind === 'del' ? 'block text-muted-text line-through' : 'block text-secondary-text'}
                >
                  {l.kind === 'add' ? '+ ' : l.kind === 'del' ? '- ' : '  '}
                  {l.text || ' '}
                </span>
              ))}
            </pre>
          </figure>
          <figure className="min-w-0">
            <figcaption className="flex items-center justify-between border-b border-white/5 px-4 py-3 font-mono text-xs text-muted-text">
              <span>cerberus scan</span>
              <span>exit code {d.exit}</span>
            </figcaption>
            <pre className={`${pane} p-4 text-[#dcdcdd]`}>
              <span className="text-muted-text">$ {d.command}</span>
              {'\n'}
              {d.output}
            </pre>
          </figure>
        </div>
      </div>
    </div>
  );
}

const pillars = [
  {
    eyebrow: 'Cite or drop',
    title: 'The model can only add, and only with proof.',
    body: 'A model finding is shown only when its quote sits on the head side of the diff at the lines it names. Anything else is dropped before Report posts, and it can never fail a change.',
  },
  {
    eyebrow: 'Forks',
    title: 'A fork gets the floor, not the model.',
    body: 'A pull request from a fork gets no secrets and no model step. The deterministic rules and scanners still review it, and the base repository posts the result.',
  },
];

function Jobs() {
  return (
    <div className="grid gap-6 md:grid-cols-2 md:gap-10">
      <div className="feature-card md:col-span-2">
        <div className="px-6 pt-6 sm:px-8 sm:pt-8">
          <p className="eyebrow">Privilege split</p>
          <p className="mt-3 max-w-xl text-sm leading-relaxed font-medium tracking-[0.014em] text-secondary-text">
            <span className="text-white">Each job holds one thing.</span> Analyze holds no secrets, Reason holds only the model key and no tools, and Report holds only the write token.
          </p>
        </div>
        <JobsDiagram />
      </div>
      {pillars.map((p) => (
        <div key={p.eyebrow} className="feature-card p-6 sm:p-8">
          <p className="eyebrow">{p.eyebrow}</p>
          <h3 className="mt-3 text-[15px] font-medium text-white">{p.title}</h3>
          <p className="mt-2 text-sm leading-relaxed font-medium tracking-[0.014em] text-secondary-text">{p.body}</p>
        </div>
      ))}
    </div>
  );
}

function Rules() {
  return (
    <ul className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
      {ruleCards(rulesCatalogue()).map((r) => (
        <li key={r.id}>
          <Link href={r.href} className="feature-card focus-ring group block h-full p-6 transition-colors hover:border-white/15">
            <span className="flex items-center justify-between gap-2">
              <span className={r.stage === 'stable' ? 'eyebrow' : 'eyebrow text-muted-text'}>{r.id}</span>
              <span className="font-mono text-xs text-muted-text">{r.stage}</span>
            </span>
            <span className="mt-3 block text-sm leading-relaxed font-medium tracking-[0.014em] text-secondary-text transition-colors group-hover:text-white">{r.title}</span>
          </Link>
        </li>
      ))}
    </ul>
  );
}

function Bench() {
  const det = benchReports().find((r) => r.name === 'deterministic.json')?.report;
  if (!det) return <p className="text-center text-secondary-text">No bench results are committed.</p>;
  const th = 'px-4 py-3 text-left font-medium';
  const td = 'px-4 py-3 tabular-nums';
  return (
    <div className="tech-field mx-auto max-w-[1000px] p-4 sm:p-12">
      <p className="font-mono text-[11px] tracking-[0.075em] text-muted-text uppercase">Fig. 1, CerberusBench, deterministic layer</p>
      <div className="mt-4 overflow-x-auto rounded-xl border border-white/6 bg-canvas/90">
        <table className="w-full font-mono text-[13px] text-secondary-text">
          <caption className="sr-only">CerberusBench, deterministic layer, per suite</caption>
          <thead className="text-[11px] tracking-[0.075em] text-muted-text uppercase">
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
              <tr key={r.suite} className="border-t border-rule">
                <th scope="row" className={`${th} text-white`}>
                  {r.suite}
                </th>
                <td className={td}>{r.cases}</td>
                <td className={td}>{r.detected}</td>
                <td className={td}>{r.knownMiss}</td>
                <td className={td}>{r.blocked}</td>
                <td className={td}>{r.falsePositives}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p className="mt-4 max-w-3xl font-mono text-xs leading-relaxed tracking-[0.017em] text-muted-text">
        Run {det.date}, rules {det.scanners_run ? 'and scanners' : 'only'}. Detected: at least one expected rule fired. Known miss: an attack its case declares Cerberus does not catch yet. Blocked: the verdict was fail. The benign suite holds clean changes, so anything it reports is a false positive. Every case is on the{' '}
        <Link href="/docs/benchmark" className={link}>
          benchmark page
        </Link>
        .
      </p>
    </div>
  );
}

function Checklist() {
  return (
    <div className="mx-auto max-w-[880px]">
      <p className="glass mb-8 rounded-xl px-5 py-4 text-sm leading-relaxed text-secondary-text">
        <span className="text-white">Not yet usable from another repository.</span> GitHub lets other owners call a reusable workflow and check out its code only once MarselOtska/cerberus is public, which it is not yet.
      </p>
      <ol className="grid gap-6">
        {checklist.map((s, i) => (
          <li key={s.title} className="feature-card min-w-0 p-6">
            <div className="flex items-start justify-between gap-4">
              <div>
                <p className="eyebrow">Step {i + 1}</p>
                <h3 className="mt-2 text-[15px] font-medium text-white">{s.title}</h3>
              </div>
              <CopyButton text={s.code} label={s.file ?? s.title} />
            </div>
            <p className="mt-2 text-sm leading-relaxed font-medium tracking-[0.014em] text-secondary-text">{s.body}</p>
            {s.file && <p className="mt-4 font-mono text-xs text-muted-text">{s.file}</p>}
            <pre className={`${pane} mt-2 rounded-lg border border-white/5 bg-canvas p-4 text-[#dcdcdd]`}>{s.code}</pre>
          </li>
        ))}
      </ol>
      <p className="mt-8 text-center text-sm text-secondary-text">
        Code owner approvals need the pull_request_review trigger, and pull requests from forks need cerberus-fork.yml;{' '}
        <Link href="/docs/getting-started" className={link}>
          getting started
        </Link>{' '}
        has both.
      </p>
    </div>
  );
}

// The closing field: the gate's own units, rule IDs on dark keys, lit only
// in a pool at the center.
function GateField() {
  const ids = ruleCards(rulesCatalogue()).map((r) => r.id);
  const cells = Array.from({ length: 48 }, (_, i) => ids[i % ids.length] ?? '');
  return (
    <div
      aria-hidden="true"
      className="mx-auto grid max-w-[1100px] grid-cols-6 gap-3 sm:grid-cols-12"
      style={{ maskImage: 'radial-gradient(ellipse 55% 75% at 50% 70%, #000 25%, transparent 75%)' }}
    >
      {cells.map((id, i) => {
        const lit = [17, 18, 29, 30].includes(i);
        return (
          <div
            key={i}
            className={`flex h-12 items-center justify-center rounded-lg font-mono text-[10px] ${lit ? 'bg-[#2a0b0e] text-[#ff9a9f] shadow-[0_0_24px_rgba(255,59,71,0.35),inset_0_1px_0_rgba(255,255,255,0.15)]' : 'bg-panel-bottom text-edge shadow-[inset_0_1px_0_rgba(255,255,255,0.06),0_0_0_1px_rgba(255,255,255,0.03)]'}`}
          >
            {id}
          </div>
        );
      })}
    </div>
  );
}

function Closing() {
  return (
    <section aria-labelledby="closing" className="px-6 pt-16 pb-40 sm:pb-56">
      <GateField />
      <div className="mx-auto mt-12 max-w-[520px] text-center">
        <h2 id="closing" className="text-[20px] leading-snug font-medium text-white">
          Put a gate in front of your agents.
        </h2>
        <p className="text-[20px] leading-snug font-medium text-secondary-text">Add one workflow file, and the next pull request is reviewed.</p>
      </div>
      <div className="mt-20 flex flex-col items-center">
        <Link href="/docs/getting-started" className="key-button">
          Get started
        </Link>
        <p className="mt-4 font-mono text-xs text-muted-text">Free and open source, Apache 2.0.</p>
      </div>
    </section>
  );
}

const footerGroups = [
  {
    title: 'Docs',
    links: [
      { text: 'Getting started', href: '/docs/getting-started' },
      { text: 'Configuration', href: '/docs/configuration' },
      { text: 'Rules', href: '/docs/rules' },
      { text: 'Benchmark', href: '/docs/benchmark' },
    ],
  },
  {
    title: 'Security',
    links: [
      { text: 'Threat model', href: '/docs/security/threat-model' },
      { text: 'Zero egress', href: '/docs/security/zero-egress' },
      { text: 'Security policy', href: `${repoURL}/blob/main/SECURITY.md` },
    ],
  },
  {
    title: 'Project',
    links: [
      { text: 'Architecture decisions', href: '/docs/adr' },
      { text: 'GitHub', href: repoURL },
      { text: 'License (Apache 2.0)', href: `${repoURL}/blob/main/LICENSE` },
    ],
  },
  {
    title: 'For agents',
    links: [
      { text: 'llms.txt', href: '/llms.txt' },
      { text: 'llms-full.txt', href: '/llms-full.txt' },
      { text: 'Config schema', href: '/schema/cerberus.json' },
    ],
  },
];

function Footer() {
  return (
    <footer className="relative isolate overflow-hidden">
      <LightSculpture dim className="absolute -top-24 left-1/2 -z-20 h-[420px] w-[1300px] max-w-none -translate-x-1/2" />
      <div
        className="relative mt-32 border-t border-rule backdrop-blur-xl"
        style={{ background: 'linear-gradient(rgba(7,8,10,0.8) 0.1%, #07080a 32.45%), radial-gradient(49.41% 64.58% at 49.4% 0px, rgba(255,255,255,0.03) 0%, rgba(255,255,255,0) 100%)' }}
      >
        <nav aria-label="Footer" className="mx-auto grid max-w-[1064px] grid-cols-2 gap-8 px-6 pt-24 pb-20 sm:grid-cols-4">
          {footerGroups.map((g) => (
            <div key={g.title}>
              <h2 className="text-sm font-medium text-white">{g.title}</h2>
              <ul className="mt-6 grid gap-4 text-sm text-secondary-text">
                {g.links.map((l) => (
                  <li key={l.href}>
                    {l.href.startsWith('/') && !l.href.endsWith('.txt') && !l.href.endsWith('.json') ? (
                      <Link href={l.href} className="focus-ring rounded-sm transition-colors duration-300 hover:text-white">
                        {l.text}
                      </Link>
                    ) : (
                      <a href={l.href} className="focus-ring rounded-sm transition-colors duration-300 hover:text-white">
                        {l.text}
                      </a>
                    )}
                  </li>
                ))}
              </ul>
            </div>
          ))}
        </nav>
        <div className="mx-auto flex max-w-[1064px] flex-wrap justify-between gap-2 border-t border-rule px-6 py-8 font-mono text-xs text-muted-text">
          <p>Cerberus, a security gate for pull requests that coding agents work on.</p>
          <p>
            Built by{' '}
            <a href="https://github.com/MarselOtska" className="focus-ring rounded-sm text-secondary-text transition-colors hover:text-white">
              Marsel Otska
            </a>
          </p>
        </div>
      </div>
    </footer>
  );
}

export default function Home() {
  return (
    <div className="bg-canvas text-white">
      <a
        href="#content"
        className="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-50 focus:rounded-md focus:bg-canvas focus:px-3 focus:py-2 focus:text-sm focus:font-medium focus:outline-2 focus:outline-white"
      >
        Skip to content
      </a>
      <Nav />
      <main>
        <Hero />
        <Chapter id="example" title="One line can rewrite your agent." line="A real bench case, and the real output of cerberus scan on it.">
          <Demo />
        </Chapter>
        <Chapter id="jobs" title="Three jobs, three separate keys." line="No job holds both the model key and the write token.">
          <Jobs />
        </Chapter>
        <Chapter id="catches" title="Rules for what your agents read." line="Stable rules can fail a check. Experimental rules only advise.">
          <Rules />
        </Chapter>
        <Chapter id="bench" title="Measured on known attacks." line="CerberusBench replays attacks and clean changes on every pull request.">
          <Bench />
        </Chapter>
        <Chapter id="adopt" title="Four steps to a gate." line="What a repository adds to run Cerberus on its pull requests.">
          <Checklist />
        </Chapter>
        <Closing />
      </main>
      <Footer />
    </div>
  );
}
