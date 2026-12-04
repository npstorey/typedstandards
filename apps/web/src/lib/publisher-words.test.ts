// typedstandards#188, phase T2 of TS-INDEX: every word T2 serves is a ruled word,
// matched by id (I9), the public effects come before the steps (I11), the header's
// "Publishers" (I13), and recognition is unchanged (I8).
//
// WHAT IS DRIVEN.
//   - The words map (`publisher-words.test-support.ts`), copied from the ruled words
//     file with the seat's two edits and the one ruled id the file does not hold.
//   - Each surface rendered in each state its words name: `/publishers` with the count
//     off; on and empty, unavailable, and listed with the anchor, a host marked
//     unreachable, a host marked failed, and addresses https, not https and none;
//     `/publishers/declare`; the pull-request template; the check's output; `/privacy`,
//     the footer and the verify line; the machine-readable file's fields; the pages'
//     titles. In each, the set of ids equals the set the conditions give, each text
//     equals the ruled text with its variables filled, and links are as ruled.
//
// The new modules are loaded through specifiers the type checker does not resolve,
// so on the base each test fails at its import or its assertion, and every commit
// type-checks.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { createElement, type FunctionComponent } from 'react';
import { markup, source, SRC } from './tsx-render.test-support.ts';
import { T2_WORDS, type Word } from './publisher-words.test-support.ts';
import { SPECIFICATION } from './site-config.ts';
import { resolveHostRecognition, HOST_DIRECTORY } from './host-directory.ts';

/* eslint-disable @typescript-eslint/no-explicit-any */
type Mod = Record<string, any>;
type Component = FunctionComponent<Record<string, unknown>>;
const INDEX_MODULE = './publisher-index.ts';
const CHECK_MODULE = './publisher-check.ts';

async function load(specifier: string): Promise<Mod> {
  return (await import(specifier)) as Mod;
}

const { PrivacyStatement, CLI_URL } = (await import('@/components/PrivacyStatement')) as unknown as { PrivacyStatement: Component; CLI_URL: string };

const LINK_CLASS = 'underline decoration-dotted hover:text-accent';
const REPOSITORY_URL = 'https://github.com/npstorey/typedstandards';
const ANCHOR_HOST = 'civicaitools.org';

/** A rendered element's text as a reader reads it: block elements part words, inline tags do not. */
function text(html: string): string {
  return html
    .replace(/<\/?(p|div|pre|li|ol|ul|dt|dd|dl|h[1-6]|section)\b[^>]*>/g, ' ')
    .replace(/<[^>]+>/g, '')
    .replace(/&#x27;/g, "'")
    .replace(/&quot;/g, '"')
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/\s+/g, ' ')
    .trim();
}

/** Every element carrying `data-statement="<id>"`, as markup, nested ones included. */
function elements(html: string, id: string): string[] {
  const out: string[] = [];
  let from = 0;
  for (;;) {
    const at = html.indexOf(`data-statement="${id}"`, from);
    if (at === -1) return out;
    const open = html.lastIndexOf('<', at);
    const tag = /^<([a-z0-9]+)/.exec(html.slice(open))![1];
    // The matching close tag, counting nested elements of the same name.
    let depth = 0;
    let i = open;
    const re = new RegExp(`<(/?)${tag}\\b[^>]*>`, 'g');
    re.lastIndex = open;
    for (let m = re.exec(html); m; m = re.exec(html)) {
      depth += m[1] ? -1 : 1;
      if (depth === 0) {
        i = m.index + m[0].length;
        break;
      }
    }
    out.push(html.slice(open, i));
    from = at + 1;
  }
}
function ids(html: string): string[] {
  return [...new Set([...html.matchAll(/data-statement="([^"]+)"/g)].map((m) => m[1]))].sort();
}
function anchors(html: string): { text: string; href: string; external?: true }[] {
  return [...html.matchAll(/<a href="([^"]+)"( target="_blank" rel="noopener noreferrer")? class="([^"]+)">([\s\S]*?)<\/a>/g)].map((m) => {
    assert.equal(m[3], LINK_CLASS, m[0]);
    return m[2] ? { text: text(m[4]), href: m[1], external: true } : { text: text(m[4]), href: m[1] };
  });
}
function fill(s: string, vars: Record<string, string>): string {
  return s.replace(/\{([a-z-]+)\}/g, (_, name: string) => {
    assert.ok(name in vars, `variable ${name}`);
    return vars[name];
  });
}

/** Each statement's text and links, by id, as the map gives them with the variables filled. */
function assertServedAsRuled(html: string, id: string, vars: Record<string, string>, opts: { links?: boolean } = {}): void {
  const word = T2_WORDS[id];
  assert.ok(word, `${id} is a ruled id`);
  const found = elements(html, id);
  assert.ok(found.length > 0, `${id} is served`);
  for (const el of found) {
    assert.equal(text(el), fill(word.text, vars).replace(/\n/g, ' '), id);
    if (opts.links === false) continue;
    const expected = (word.links ?? []).map((l) => ({ ...l, text: fill(l.text, vars), href: fill(l.href, vars) }));
    assert.deepEqual(anchors(el), expected, `${id}: links`);
  }
}

/** The T2-set and fixed values of the words' variables. */
function varsWith(extra: Record<string, string> = {}): Record<string, string> {
  const samples: Record<string, string> = {};
  for (const w of Object.values(T2_WORDS)) Object.assign(samples, w.variables ?? {});
  return {
    ...samples,
    'specification-url': SPECIFICATION.url,
    'anchor-host': ANCHOR_HOST,
    'repository-url': REPOSITORY_URL,
    'cli-url': CLI_URL,
    'index-name': 'https://typedstandards.org',
    'index-file-address': '/.well-known/typed-publisher-index.json',
    'how-to-address': 'https://typedstandards.org/publishers/declare',
    'declared-hosts-file': 'apps/web/declared-hosts.json',
    ...extra,
  };
}

// --- The words map --------------------------------------------------------------------

test('I9: the words map holds the 115 ids, the two edits among them, the 116th ruled id, the 117th pending, and none of the ten unshipped', () => {
  const all = Object.keys(T2_WORDS);
  assert.equal(all.length, 117);
  assert.deepEqual(all.filter((id) => T2_WORDS[id].edit), ['template-check-host', 'refuse-non-public']);
  assert.deepEqual(all.filter((id) => T2_WORDS[id].ruledOutside), ['refuse-registry-not-fetched']);
  assert.deepEqual(all.filter((id) => T2_WORDS[id].pending), ['refuse-registry-not-named']);
  assert.equal(
    T2_WORDS['refuse-registry-not-fetched'].text,
    'No key registry could be fetched from {registry-address}. Serve your key registry at that address, then run the check again.',
  );
  assert.equal(
    T2_WORDS['refuse-registry-not-named'].text,
    'The declaration file names no key registry. Build your declaration file again naming the key registry on {declared-origin}, and serve that file.',
  );
  for (const id of [
    'template-check-understand-origin', 'usage-listed-link', 'publishers-failed-explained-shown', 'declare-failed-check-shown', 'publishers-failed-leaves',
    'declare-failed-check-leaves', 'publishers-failed-explained-days-out', 'declare-failed-check-days-out', 'privacy-check-keeps-failed-days', 'privacy-check-retention-failed-days',
  ]) {
    assert.ok(!(id in T2_WORDS), id);
  }
  assert.equal(
    T2_WORDS['template-check-host'].text,
    "I act for this website. Its signed declaration names this index, {index-name}, and its declaration file is served at the declaration's address on the website.",
  );
});

// --- /publishers ------------------------------------------------------------------------

const PAGE_STATES: Record<string, (p: any) => boolean> = {
  'a host is listed': (p) => p?.state === 'listed',
  'the anchor host is listed': (p) => p?.state === 'listed' && p.publishers.some((x: any) => x.host === ANCHOR_HOST),
  'a listed host whose declaration or key registry could not be fetched at the last check': (p) => p?.state === 'listed' && p.publishers.some((x: any) => x.mark === 'unreachable'),
  'the list was read, and the check has listed no host': (p) => p?.state === 'empty',
  'the read of the list failed and no earlier copy of the page is served': (p) => p?.state === 'unavailable',
  'a listed host whose declaration was fetched at the last check and did not pass it': (p) => p?.state === 'listed' && p.publishers.some((x: any) => x.mark === 'failed'),
  'a listed host whose declaration was fetched at the last check and did not pass it (in place of each of its two counts)': (p) =>
    p?.state === 'listed' && p.publishers.some((x: any) => x.mark === 'failed'),
  'a host is listed, and its declaration gives that address': (p) => p?.state === 'listed' && p.publishers.some((x: any) => x.filterPolicy || x.governance),
  'a host is listed, and its declaration gives no address for that column': (p) =>
    p?.state === 'listed' && p.publishers.some((x: any) => x.recordsList === null || (x.filterPolicy === null && x.governance === null)),
  'a host is listed, and its declaration gives an address for that column that is not an https URL': (p) =>
    p?.state === 'listed' && p.publishers.some((x: any) => [x.recordsList, x.filterPolicy, x.governance].some((v) => v !== null && !v.startsWith('https://'))),
};

function shownOn(word: Word, count: boolean, publishers: any, predicates: Record<string, (p: any) => boolean>): boolean {
  if (word.conditions.count !== 'any' && (word.conditions.count === 'on') !== count) return false;
  if (word.conditions.state !== undefined) {
    const holds = predicates[word.conditions.state];
    assert.ok(holds, `a predicate for "${word.conditions.state}"`);
    if (!count || !holds(publishers)) return false;
  }
  return true;
}

function publisher(over: Record<string, unknown>) {
  return {
    origin: 'https://records.example.org',
    host: 'records.example.org',
    displayName: 'Example Records',
    listedDay: '2026-12-01',
    checkedDay: '2026-12-12',
    goodDay: '2026-12-12',
    mark: null,
    counts: { last30: 96, sinceListed: 96 },
    recordsList: null,
    filterPolicy: null,
    governance: null,
    ...over,
  };
}

const PAGE_FIXTURES: [string, boolean, unknown][] = [
  ['count off', false, null],
  ['empty', true, { state: 'empty' }],
  ['unavailable', true, { state: 'unavailable' }],
  [
    'listed: the anchor, unreachable, failed, every kind of address',
    true,
    {
      state: 'listed',
      publishers: [
        publisher({ origin: 'https://archive.example.net', host: 'archive.example.net', displayName: 'Archive', mark: 'failed', goodDay: '2026-12-10', counts: null, recordsList: 'https://archive.example.net/r.json' }),
        publisher({ origin: 'https://civicaitools.org', host: 'civicaitools.org', displayName: 'Civic', counts: { last30: 301, sinceListed: 301 }, filterPolicy: 'https://civicaitools.org/p', governance: 'https://civicaitools.org/g' }),
        publisher({ mark: 'unreachable', goodDay: '2026-12-11', filterPolicy: 'http://records.example.org/p' }),
      ],
    },
  ],
  ['listed: one plain host', true, { state: 'listed', publishers: [publisher({ recordsList: 'https://records.example.org/r.json', governance: 'https://records.example.org/g' })] }],
];

function longDay(day: string): string {
  return new Date(`${day}T00:00:00Z`).toLocaleDateString('en-US', { year: 'numeric', month: 'long', day: 'numeric', timeZone: 'UTC' });
}

test('I9 and I10: /publishers serves the ids its conditions give, each as ruled, in every state; nothing else is a word', async () => {
  const { PublishersStatement } = (await load('@/components/PublishersStatement')) as Record<string, Component>;
  const pageIds = Object.keys(T2_WORDS).filter((id) => T2_WORDS[id].surface === '4 /publishers' && !id.startsWith('publishers-meta-'));
  const seen = new Set<string>();
  for (const [label, count, publishers] of PAGE_FIXTURES) {
    const html = markup(createElement(PublishersStatement, { lookupCount: count, publishers }));
    // "That address" is each link's own: the filter policy's, the governance's, given as an https address.
    const gives = (field: string) => p(publishers) && (publishers as any).publishers.some((x: any) => typeof x[field] === 'string' && x[field].startsWith('https://'));
    const expected = pageIds
      .filter((id) => shownOn(T2_WORDS[id], count, publishers, PAGE_STATES))
      .filter((id) => (id === 'publishers-link-filter-policy' ? gives('filterPolicy') : id === 'publishers-link-governance' ? gives('governance') : true))
      .sort();
    assert.deepEqual(ids(html), expected, label);
    for (const id of expected) {
      seen.add(id);
      const p = publishers as any;
      const marked = (mark: string) => p.publishers.find((x: any) => x.mark === mark);
      const vars =
        id === 'publishers-mark-unreachable'
          ? varsWith({ 'failed-day': longDay(marked('unreachable').checkedDay), 'good-day': longDay(marked('unreachable').goodDay) })
          : id === 'publishers-mark-failed'
            ? varsWith({ 'failed-day': longDay(marked('failed').checkedDay), 'good-day': longDay(marked('failed').goodDay) })
            : varsWith();
      // A link label sits inside its link; the link is checked by its address below.
      const isLabelInLink = ['publishers-link-filter-policy', 'publishers-link-governance', 'publishers-col-records'].includes(id);
      assertServedAsRuled(html, id, vars, { links: !isLabelInLink });
    }
    // No word outside the statements: what remains is the publishers' own names, addresses, days and counts.
    let rest = html;
    for (const id of expected) for (const el of elements(html, id)) rest = rest.replace(el, '');
    let remaining = text(rest);
    if (p(publishers)) {
      for (const x of (publishers as any).publishers) {
        for (const v of [x.displayName, x.origin, longDay(x.listedDay), longDay(x.checkedDay), ...(x.counts ? [x.counts.last30, x.counts.sinceListed].map(String) : [])]) {
          remaining = remaining.split(v).join(' ');
        }
      }
      remaining = remaining.replace(/[·,]/g, ' ');
    }
    assert.equal(remaining.replace(/\s+/g, ''), '', `${label}: words outside a statement`);
  }
  assert.deepEqual([...seen].sort(), pageIds.sort(), 'every /publishers id is served in some state');
});
function p(publishers: unknown): boolean {
  return (publishers as any)?.state === 'listed';
}

test('I9: /publishers links each address only when it is https, and its rows link the origin', async () => {
  const { PublishersStatement } = (await load('@/components/PublishersStatement')) as Record<string, Component>;
  const html = markup(createElement(PublishersStatement, { lookupCount: true, publishers: PAGE_FIXTURES[3][2] }));
  assert.match(html, /<a href="https:\/\/civicaitools\.org\/p" target="_blank" rel="noopener noreferrer" class="[^"]+"><span data-statement="publishers-link-filter-policy">Filter policy<\/span><\/a>/);
  assert.match(html, /<a href="https:\/\/civicaitools\.org\/g" target="_blank" rel="noopener noreferrer" class="[^"]+"><span data-statement="publishers-link-governance">Governance<\/span><\/a>/);
  assert.match(html, /<a href="https:\/\/archive\.example\.net\/r\.json" target="_blank" rel="noopener noreferrer" class="[^"]+"><span data-statement="publishers-col-records">Records list<\/span><\/a>/);
  assert.doesNotMatch(html, /href="http:\/\//, 'an address that is not https is not linked');
  assert.match(html, /<a href="https:\/\/records\.example\.org" target="_blank" rel="noopener noreferrer"/);
  // I6: the page asks the browser for nothing from a publisher's host: no image, script, frame, stylesheet or hint.
  assert.doesNotMatch(html, /<(img|script|iframe|link|source|video|audio|object|embed)\b/);
});

test('I9: the pages\' titles and descriptions', async () => {
  const { publishersMetadata } = await load('@/components/PublishersStatement');
  const { declareMetadata } = await load('@/components/DeclareStatement');
  assert.deepEqual(publishersMetadata, { title: T2_WORDS['publishers-meta-title'].text, description: T2_WORDS['publishers-meta-description'].text });
  assert.deepEqual(declareMetadata, { title: T2_WORDS['declare-meta-title'].text, description: T2_WORDS['declare-meta-description'].text });
});

// --- /publishers/declare, I11 -----------------------------------------------------------

const DECLARE_ORDER = [
  'declare-eyebrow', 'declare-heading', 'declare-intro',
  'declare-public-heading', 'declare-public-listing', 'declare-public-links', 'declare-public-count', 'declare-public-origin', 'declare-public-pr-and-commit', 'declare-public-not', 'declare-public-withdraw',
  'declare-steps-heading', 'declare-step-own-origin', 'declare-step-write', 'declare-step-sign', 'declare-step-view', 'declare-step-verify', 'declare-step-serve-file', 'declare-step-pr', 'declare-step-sign-off', 'declare-step-merge', 'declare-step-listed',
  'declare-no-timestamp', 'declare-daily-check', 'declare-failed-check', 'declare-refusals-pointer',
  'declare-withdraw-heading', 'declare-withdraw-leaves', 'declare-withdraw-remains', 'declare-withdraw-pr-and-commit', 'declare-withdraw-private', 'declare-withdraw-not-by-removal', 'declare-withdraw-sign', 'declare-withdraw-serve', 'declare-withdraw-lost-key', 'declare-withdraw-again',
  'declare-removal-heading', 'declare-removal-rule', 'declare-removal-on-request', 'declare-removal-effect', 'declare-removal-report',
];

test('I9 and I11: /publishers/declare serves every declare id as ruled, what declaring makes public before the steps, then withdrawing', async () => {
  const { DeclareStatement } = (await load('@/components/DeclareStatement')) as Record<string, Component>;
  const html = markup(createElement(DeclareStatement, {}));
  const declareIds = Object.keys(T2_WORDS).filter((id) => id.startsWith('declare-') && !id.startsWith('declare-meta-'));
  assert.deepEqual(ids(html), declareIds.sort());
  const order = [...html.matchAll(/data-statement="([^"]+)"/g)].map((m) => m[1]);
  assert.deepEqual(order, DECLARE_ORDER, 'the order the memo\'s drawing lays out');
  for (const id of declareIds) assertServedAsRuled(html, id, varsWith());
  // The commands are the words file's samples, each on a line of its own; the withdrawal's serve step breaks its line around its command.
  for (const id of ['declare-step-sign', 'declare-step-view', 'declare-step-verify', 'declare-withdraw-sign', 'declare-withdraw-serve']) {
    const el = elements(html, id)[0];
    const command = Object.values(T2_WORDS[id].variables ?? {}).find((v) => v.startsWith('npx '))!;
    const pre = /<pre[^>]*><code[^>]*>([\s\S]*?)<\/code><\/pre>/.exec(el);
    assert.ok(pre, `${id}: a command block`);
    assert.equal(text(pre[1]), command, id);
    // Each argument is one unbreakable span; the block wraps only between them.
    assert.deepEqual([...pre[1].matchAll(/<span class="whitespace-nowrap">([^<]*)<\/span>/g)].map((m) => m[1].replace(/&gt;/g, '>').replace(/&lt;/g, '<')), command.split(' '));
  }
  assert.match(elements(html, 'declare-withdraw-serve')[0], /^<div[^>]*><p>Then build your declaration file again with the withdrawal in it:<\/p><pre[\s\S]*<\/pre><p[^>]*>Check it as before, and serve it at the same address\.<\/p><\/div>$/);
  assert.equal(T2_WORDS['declare-withdraw-serve'].text.split('\n').length, 3);
});

/** The template's blocks, markdown stripped: each paragraph, heading and list item. */
function templateBlocks(md: string): string[] {
  return md
    .split('\n')
    .map((l) => l.trim())
    .filter((l) => l !== '')
    .map((l) => l.replace(/^### /, '').replace(/^\d+\. /, '').replace(/^- \[ \] /, '').replace(/`/g, ''));
}

test('I11: the pull-request template carries, in order, every statement that names it and the template statements, and nothing else', () => {
  const md = fs.readFileSync(path.join(SRC, '..', '..', '..', '.github', 'PULL_REQUEST_TEMPLATE', 'declare-website.md'), 'utf8');
  const onTemplate = Object.keys(T2_WORDS).filter((id) => T2_WORDS[id].alsoOn?.includes('the pull-request template'));
  const expected = [
    'template-lead',
    ...onTemplate.filter((id) => id.startsWith('declare-public-')),
    // The one id the template carries beyond those whose `alsoOn` names it: the heading
    // template-390.png draws (the seat's 7397224603; the words file's alsoOn leaves it out).
    'declare-withdraw-heading',
    ...onTemplate.filter((id) => id.startsWith('declare-withdraw-')),
    'template-steps-pointer',
    'template-check-understand-commit',
    'template-check-host',
    'template-check-entry',
    'template-check-signed-off',
    'template-consent-note',
  ];
  assert.deepEqual(
    Object.keys(T2_WORDS).filter((id) => id.startsWith('template-')).sort(),
    expected.filter((id) => id.startsWith('template-')).sort(),
  );
  const vars = varsWith();
  assert.deepEqual(templateBlocks(md), expected.map((id) => fill(T2_WORDS[id].text, vars)));
  // Markdown syntax and checkbox markers only, around the statements.
  assert.equal((md.match(/^- \[ \] /gm) ?? []).length, 4);
  assert.match(md, /^### What declaring makes public$/m);
  assert.match(md, /^### Withdrawing$/m, 'at the level of the template\'s other heading');
});

// --- The check's output -----------------------------------------------------------------

test('I9: the check prints each refusal as ruled, the edit and the 116th id included', async () => {
  const { REFUSALS } = await load(CHECK_MODULE);
  const ruledIds = Object.keys(T2_WORDS).filter((id) => T2_WORDS[id].surface === '8 refusal reasons');
  assert.deepEqual(Object.keys(REFUSALS).sort(), ruledIds.sort());
  for (const id of ruledIds) assert.equal(REFUSALS[id], T2_WORDS[id].text, id);
});

test('I9: the machine-readable file\'s three string fields are ruled', async () => {
  const { INDEX_FILE_WORDS } = await load(INDEX_MODULE);
  assert.equal(INDEX_FILE_WORDS.informational, T2_WORDS['index-file-informational'].text);
  assert.equal(INDEX_FILE_WORDS.counts, T2_WORDS['index-file-counts'].text);
  assert.equal(INDEX_FILE_WORDS.noNumber, T2_WORDS['index-file-no-number'].text);
});

// --- /privacy, the footer and the verify line --------------------------------------------

test('I9: /privacy serves serves-files in every build, and with the count lookups-listed, privacy-check-keeps and privacy-check-retention-latest; not serves or lookups-monthly', () => {
  for (const analytics of [null, { service: 'plausible', id: 'pa-testkeyabcdef0123456' }]) {
    const on = markup(createElement(PrivacyStatement, { analytics, lookupCount: {} }));
    const off = markup(createElement(PrivacyStatement, { analytics, lookupCount: null }));
    for (const id of ['serves-files', 'lookups-listed', 'privacy-check-keeps', 'privacy-check-retention-latest']) assertServedAsRuled(on, id, varsWith());
    assertServedAsRuled(off, 'serves-files', varsWith());
    assert.doesNotMatch(off, /lookups-listed|privacy-check-/);
    for (const html of [on, off]) assert.doesNotMatch(html, /data-statement="(serves|lookups-monthly)"/);
    // The two new statements follow lookup-defined, in the lookups section.
    const order = ['lookups-listed', 'lookup-defined', 'privacy-check-keeps', 'privacy-check-retention-latest'].map((id) => on.indexOf(`data-statement="${id}"`));
    assert.ok(order.every((at, i) => at > 0 && (i === 0 || at > order[i - 1])));
  }
});

test('I9: the footer and the verify line serve footer-count-listed and lookup-count-listed, and not lookup-count', async () => {
  const { FooterLine } = (await load('@/components/FooterLine')) as Record<string, Component>;
  const { LookupCountLine } = (await load('@/components/LookupCountLine')) as Record<string, Component>;
  assertServedAsRuled(markup(createElement(FooterLine, { lookupCount: true })), 'footer-count-listed', varsWith());
  assert.doesNotMatch(markup(createElement(FooterLine, { lookupCount: false })), /data-statement/);
  const line = markup(createElement(LookupCountLine, {}));
  assertServedAsRuled(line, 'lookup-count-listed', varsWith());
  assert.doesNotMatch(line, /data-statement="lookup-count"/);
});

// --- I13: the header ----------------------------------------------------------------------

test('I13: the header links Publishers after Examples and before Roadmap, in every build', () => {
  const layout = source('app/layout.tsx');
  const nav = layout.slice(layout.indexOf('<nav'), layout.indexOf('</nav>'));
  const hrefs = [...nav.matchAll(/<Link href="([^"]+)" className="hover:text-accent">\s*([A-Za-z]+)\s*<\/Link>/g)].map((m) => [m[1], m[2]]);
  assert.deepEqual(hrefs, [['/verify', 'Verify'], ['/badge', 'Badge'], ['/examples', 'Examples'], ['/publishers', T2_WORDS['header-publishers-link'].text], ['/roadmap', 'Roadmap']]);
  assert.deepEqual(T2_WORDS['header-publishers-link'].links, [{ text: 'Publishers', href: '/publishers' }]);
  // Not under a build switch.
  const before = nav.slice(0, nav.indexOf('href="/publishers"'));
  assert.doesNotMatch(before.slice(before.lastIndexOf('</Link>')), /SITE_|&&|\?/);
});

// --- I8: recognition is unchanged -----------------------------------------------------------

test('I8: a host in the index and not in the directory is not recognized, and no verify-flow module imports the index', async () => {
  const listed = 'records.example.org';
  assert.ok(!JSON.stringify(HOST_DIRECTORY).includes(listed), 'the index fixture host is not in the directory');
  const recognition = resolveHostRecognition(
    { trustRegistryUrl: `https://${listed}/.well-known/typed-publisher.json` },
    { status: 'active', verified: true, kid: 'example:declaration-key' },
    HOST_DIRECTORY,
    'declared-url',
  );
  assert.notEqual(recognition.status, 'known_publisher');
  assert.equal(recognition.status, 'unknown_publisher');
  for (const file of ['lib/verify-flow.ts', 'lib/host-directory.ts', 'components/Verifier.tsx', 'lib/trust-signal.ts']) {
    assert.doesNotMatch(source(file), /publisher-index|publisher-check|declared-hosts/, file);
  }
});
