// typedstandards#188, phase U of TS-INDEX: `/usage`, the lookup count's totals by
// finished UTC month with the rule of three (G0-14 = B), the privacy page's
// changed lines (W0-06 = A, W0-23 = B) and the footer's "Usage" (W0-07 = A).
//
// WHAT IS DRIVEN.
//   - The reader: `sqlLookupStore(query).months()` over an in-memory table the test
//     gives, whose query function evaluates `MONTHS_SQL` over fixture rows; then
//     `usageByMonth` at a clock the test gives, and `UsageStatement` rendered from
//     what it returns. Hosts are reserved names, and the anchor (U1, U2).
//   - The statement, pinned as text; it names a host only inside its count (U1).
//   - The page's decision on a failed read: "unavailable" at build, a throw at a
//     regeneration, so the framework keeps the last good copy (item 3).
//   - Every word `/usage` serves, by id, in each state its words name, against the
//     ruled map (`usage-words.test-support.ts`); the count off and the dashboard
//     unset (U4, U5).
//   - `/privacy`'s three changed statements and the two it retires (U5), and that it
//     prints no total and no counted day (U1).
//   - The footer's "Usage", read from `layout.tsx` (U7).
//
// The new modules and exports are loaded through specifiers the type checker does
// not resolve, so on the base each test fails at its import or its assertion, and
// every commit type-checks.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { domainToUnicode } from 'node:url';
import { createElement, type FunctionComponent } from 'react';
import { markup, source } from './tsx-render.test-support.ts';
import { joinLeadIn, WORDS, type Conditions, type Link } from './usage-words.test-support.ts';
import { dashboardLabel } from './analytics.ts';

type Query = (text: string, params: unknown[]) => Promise<Record<string, unknown>[]>;
interface Month {
  month: string;
  firstDay: string;
  lookups: number;
  websites: number;
}
type Usage =
  | { state: 'months'; rows: { month: string; lookups: number | null }[]; firstDay: string | null }
  | { state: 'none-yet' }
  | { state: 'unavailable' };
interface UsageModule {
  MONTHS_SQL: string;
  TOTALS_SQL: string;
  USAGE_MIN_WEBSITES: number;
  sqlLookupStore(query: Query): { months(): Promise<Month[]> };
  usageByMonth(months: Month[] | null, now: number): Usage;
  usageForPage(months: Month[] | null, now: number, building: boolean): Usage;
}
type Component = FunctionComponent<Record<string, unknown>>;

const COUNT_MODULE = './lookup-count.ts';
const USAGE_COMPONENT = '@/components/UsageStatement';

async function usageModule(): Promise<UsageModule> {
  const mod = (await import(COUNT_MODULE)) as Record<string, unknown>;
  for (const name of ['sqlLookupStore', 'usageByMonth', 'usageForPage']) {
    assert.equal(typeof mod[name], 'function', `lookup-count.ts exports ${name}`);
  }
  assert.equal(typeof mod.MONTHS_SQL, 'string', 'lookup-count.ts exports MONTHS_SQL');
  return mod as unknown as UsageModule;
}
async function usageComponent(): Promise<{
  UsageStatement: Component;
  usageMetadata(lookupCount: boolean): Record<string, unknown>;
}> {
  const mod = (await import(USAGE_COMPONENT)) as Record<string, unknown>;
  assert.equal(typeof mod.UsageStatement, 'function');
  assert.equal(typeof mod.usageMetadata, 'function');
  return mod as never;
}

const privacyModule = (await import('@/components/PrivacyStatement')) as unknown as {
  PrivacyStatement: Component;
  CLI_URL: string;
  PRIVACY_LAST_CHANGED?: string;
};
const { PrivacyStatement, CLI_URL } = privacyModule;

// --- Fixtures (synthetic) ------------------------------------------------------------

const ANCHOR = 'civicaitools.org'; // host-directory.ts: the bare-identifier anchor
const IDN = 'xn--bcher-kva.example.com';
// The synthetic dashboard address (analytics.test.ts) names example.org, so the
// store's hosts are other reserved names.
const HOSTS = ['records.example.org', 'example.net', IDN];
const DASHBOARD = 'https://plausible.io/example.org';
const ANALYTICS_ON = { service: 'plausible', id: 'pa-testkeyabcdef0123456' };
const ANALYTICS_DASHBOARD = { ...ANALYTICS_ON, dashboardUrl: DASHBOARD };

type Row = [day: string, host: string, lookups: number];
// November 2026: from the 29th, two websites, 4,817 lookups: not shown.
// December 2026: three websites, the anchor among them, 2,953 lookups: shown.
// January 2027: no rows: not shown. February 2027: the month in progress, 6,271.
const ROWS: Row[] = [
  ['2026-11-29', ANCHOR, 4000],
  ['2026-11-30', 'records.example.org', 817],
  ['2026-12-01', ANCHOR, 1000],
  ['2026-12-14', 'example.net', 1500],
  ['2026-12-31', IDN, 453],
  ['2027-02-01', 'records.example.org', 3000],
  ['2027-02-09', 'example.net', 3000],
  ['2027-02-10', IDN, 271],
];
const FEB_10 = Date.UTC(2027, 1, 10, 12, 0, 0);
const FEB_11 = Date.UTC(2027, 1, 11, 12, 0, 0);
const WITHHELD_TOTAL = 4817;
const IN_PROGRESS_TOTAL = 6271;
const ALL_TIME_TOTAL = 14041;

/** The table the test gives: `MONTHS_SQL`, evaluated over the rows as Postgres would answer it. */
function memoryQuery(rows: Row[], monthsSql: string): Query {
  return async (text) => {
    assert.equal(text, monthsSql, 'only the months statement is read');
    const byMonth = new Map<string, { first: string; sum: number; hosts: Set<string> }>();
    for (const [day, host, lookups] of rows) {
      const key = day.slice(0, 7);
      const m = byMonth.get(key) ?? { first: day, sum: 0, hosts: new Set<string>() };
      m.first = day < m.first ? day : m.first;
      m.sum += lookups;
      m.hosts.add(host);
      byMonth.set(key, m);
    }
    return [...byMonth.keys()].sort().map((month) => {
      const m = byMonth.get(month)!;
      return { month, first_day: m.first, lookups: String(m.sum), websites: String(m.hosts.size) };
    });
  };
}

async function usageAt(rows: Row[], now: number): Promise<Usage> {
  const { sqlLookupStore, usageByMonth, MONTHS_SQL } = await usageModule();
  return usageByMonth(await sqlLookupStore(memoryQuery(rows, MONTHS_SQL)).months(), now);
}

function text(html: string): string {
  return html
    .replace(/<[^>]+>/g, '')
    .replace(/&#x27;/g, "'")
    .replace(/&quot;/g, '"')
    .replace(/&amp;/g, '&')
    .replace(/\s+/g, ' ')
    .trim();
}

/** Every element carrying `data-statement="<id>"`, as markup. */
function elements(html: string, id: string): string[] {
  const out: string[] = [];
  let from = 0;
  for (;;) {
    const at = html.indexOf(`data-statement="${id}"`, from);
    if (at === -1) return out;
    const open = html.lastIndexOf('<', at);
    const tag = /^<([a-z0-9]+)/.exec(html.slice(open))![1];
    const close = html.indexOf(`</${tag}>`, at);
    out.push(html.slice(open, close + tag.length + 3));
    from = close;
  }
}
function ids(html: string): string[] {
  return [...new Set([...html.matchAll(/data-statement="([^"]+)"/g)].map((m) => m[1]))].sort();
}

const LINK_CLASS = 'underline decoration-dotted hover:text-accent';
function anchors(html: string): Link[] {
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

/** Each statement's text and links, by id, as the ruled map gives them with its variables filled. */
function assertServedAsRuled(html: string, id: string, vars: Record<string, string>): void {
  const word = WORDS[id];
  assert.ok(word, `${id} is a ruled id`);
  const found = elements(html, id);
  assert.ok(found.length > 0, `${id} is served`);
  for (const el of found) {
    if (id === 'usage-not-counted') {
      const lead = /^<div[^>]*><p>([\s\S]*?)<\/p>/.exec(el);
      assert.ok(lead, 'a lead-in');
      const items = [...el.matchAll(/<li>([\s\S]*?)<\/li>/g)].map((m) => text(m[1]));
      assert.equal(items.length, 4);
      assert.equal(joinLeadIn(text(lead[1]), items), word.text);
    } else {
      assert.equal(text(el), fill(word.text, vars), id);
    }
    const expected = (word.links ?? []).map((l) => ({ ...l, text: fill(l.text, vars), href: fill(l.href, vars) }));
    assert.deepEqual(anchors(el), expected, `${id}: links`);
  }
}

// --- What `/usage` should serve, by the ruled conditions ----------------------------------

interface Config {
  count: boolean;
  analytics: 'off' | 'on' | 'dashboard';
  usage?: Usage;
}
const STATE: Record<string, (u: Usage) => boolean> = {
  'a finished month under the rule of three': (u) => u.state === 'months' && u.rows.some((r) => r.lookups === null),
  'the first counted day is not the first day of its month, and that month has ended': (u) =>
    u.state === 'months' && u.firstDay !== null,
  'no finished month has a counted lookup': (u) => u.state === 'none-yet',
  'the read of the totals failed and no earlier copy of the page is served': (u) => u.state === 'unavailable',
};
/** The seat's ruling 2 (anchor comment 7320288733): the table, and its two labels, only once a finished month has a counted lookup. */
const WITH_TABLE = new Set(['usage-col-month', 'usage-col-lookups']);

function shown(c: Conditions, cfg: Config): boolean {
  if (c.count !== 'any' && (c.count === 'on') !== cfg.count) return false;
  if (c.analytics !== 'any' && (c.analytics === 'on') !== (cfg.analytics !== 'off')) return false;
  if (c.dashboard !== 'any' && (c.dashboard === 'set') !== (cfg.analytics === 'dashboard')) return false;
  if (c.state !== undefined) {
    const holds = STATE[c.state];
    assert.ok(holds, `a predicate for "${c.state}"`);
    if (!cfg.usage || !holds(cfg.usage)) return false;
  }
  return true;
}
function expectedUsageIds(cfg: Config): string[] {
  return Object.entries(WORDS)
    .filter(([id]) => id.startsWith('usage-') && !id.startsWith('usage-meta-'))
    .filter(([id, w]) => shown(w.conditions, cfg) && (!WITH_TABLE.has(id) || cfg.usage?.state === 'months'))
    .map(([id]) => id)
    .sort();
}

async function renderUsage(cfg: Config): Promise<string> {
  const { UsageStatement } = await usageComponent();
  const analytics = cfg.analytics === 'off' ? null : cfg.analytics === 'on' ? ANALYTICS_ON : ANALYTICS_DASHBOARD;
  return markup(createElement(UsageStatement, { analytics, usage: cfg.count ? cfg.usage : null }));
}

const VARS = {
  'first-day': 'November 29, 2026',
  'first-month': 'November 2026',
  'dashboard-label': dashboardLabel(DASHBOARD),
  'dashboard-url': DASHBOARD,
  // The notice phase's {asking-day}: UsageStatement's ASKING_DAY as the site writes a day.
  'asking-day': ((day: unknown) => (typeof day === 'string' ? longDay(day) : 'ASKING_DAY is not set'))(
    ((await import(USAGE_COMPONENT)) as { ASKING_DAY?: unknown }).ASKING_DAY,
  ),
};

async function allStates(): Promise<[string, Config][]> {
  const states: [string, Usage | undefined][] = [
    ['count off', undefined],
    ['months shown, one withheld, the first day mid-month', await usageAt(ROWS, FEB_10)],
    ['months shown, the first day the first of its month', await usageAt([['2026-12-01', ANCHOR, 5], ['2026-12-02', 'example.net', 6], ['2026-12-03', IDN, 7]], FEB_10)],
    ['no finished month', await usageAt([['2027-02-01', ANCHOR, 9]], FEB_10)],
    ['nothing counted', await usageAt([], FEB_10)],
    ['a failed read', { state: 'unavailable' }],
  ];
  const out: [string, Config][] = [];
  for (const [label, usage] of states) {
    for (const analytics of ['off', 'on', 'dashboard'] as const) {
      out.push([`${label}; analytics ${analytics}`, { count: usage !== undefined, analytics, usage }]);
    }
  }
  return out;
}

// --- U1: totals by finished UTC month, the floor, no running total -------------------------

test('U1: the reader returns months, totals and a count of websites, and no name', async () => {
  const { sqlLookupStore, MONTHS_SQL, TOTALS_SQL } = await usageModule();
  assert.equal(
    MONTHS_SQL,
    "SELECT to_char(day, 'YYYY-MM') AS month, to_char(min(day), 'YYYY-MM-DD') AS first_day, " +
      'sum(lookups)::text AS lookups, count(DISTINCT host)::text AS websites FROM lookup_counts GROUP BY 1 ORDER BY 1',
  );
  assert.equal(MONTHS_SQL.split('count(DISTINCT host)').length, 2, 'the host is counted once');
  assert.doesNotMatch(MONTHS_SQL.replace('count(DISTINCT host)', ''), /\bhost\b/);
  assert.doesNotMatch(TOTALS_SQL, /\bhost\b/);
  const months = await sqlLookupStore(memoryQuery(ROWS, MONTHS_SQL)).months();
  assert.deepEqual(months, [
    { month: '2026-11', firstDay: '2026-11-29', lookups: 4817, websites: 2 },
    { month: '2026-12', firstDay: '2026-12-01', lookups: 2953, websites: 3 },
    { month: '2027-02', firstDay: '2027-02-01', lookups: 6271, websites: 3 },
  ]);
  for (const m of months) {
    assert.deepEqual(Object.keys(m), ['month', 'firstDay', 'lookups', 'websites']);
    for (const value of Object.values(m)) assert.ok(![ANCHOR, ...HOSTS].includes(String(value)), String(value));
  }
  // A column the statement does not name is dropped, whatever the query answers.
  const extra = sqlLookupStore(async () => [{ month: '2026-12', first_day: '2026-12-01', lookups: '5', websites: '3', host: ANCHOR }]);
  assert.deepEqual(await extra.months(), [{ month: '2026-12', firstDay: '2026-12-01', lookups: 5, websites: 3 }]);
});

test('U1: every printed total is a finished UTC month\'s, under the rule of three', async () => {
  const { USAGE_MIN_WEBSITES } = await usageModule();
  assert.equal(USAGE_MIN_WEBSITES, 3);
  const usage = await usageAt(ROWS, FEB_10);
  // Newest first; January has no rows; November had two websites; December three, the anchor among them.
  assert.deepEqual(usage, {
    state: 'months',
    rows: [
      { month: '2027-01', lookups: null },
      { month: '2026-12', lookups: 2953 },
      { month: '2026-11', lookups: null },
    ],
    firstDay: '2026-11-29',
  });
  const html = await renderUsage({ count: true, analytics: 'off', usage });
  const rows = [...html.matchAll(/<tr class="border-b border-border"><td class="py-2">([^<]+)<\/td><td class="py-2 text-right">(.*?)<\/td><\/tr>/g)].map(
    (m) => [m[1], text(m[2])],
  );
  assert.deepEqual(rows, [
    ['January 2027', 'not shown'],
    ['December 2026', '2,953'],
    ['November 2026', 'not shown'],
  ]);
  // The withheld month's total, the month in progress's and the all-time total, in no form.
  for (const n of [WITHHELD_TOTAL, IN_PROGRESS_TOTAL, ALL_TIME_TOTAL]) {
    for (const form of [String(n), n.toLocaleString('en-US')]) assert.ok(!html.includes(form), form);
  }
  // At the first of a month, the month just ended is finished.
  const march = await usageAt(ROWS, Date.UTC(2027, 2, 1, 0, 0, 0));
  assert.equal(march.state === 'months' && march.rows[0].month, '2027-02');
  assert.equal(march.state === 'months' && march.rows[0].lookups, IN_PROGRESS_TOTAL);
});

test('U1: rows in the month in progress change nothing; renders a day apart are byte-equal', async () => {
  const feb10 = await renderUsage({ count: true, analytics: 'dashboard', usage: await usageAt(ROWS, FEB_10) });
  const later: Row[] = [...ROWS, ['2027-02-11', ANCHOR, 50_000], ['2027-02-11', 'example.net', 12]];
  const feb11 = await renderUsage({ count: true, analytics: 'dashboard', usage: await usageAt(later, FEB_11) });
  assert.equal(feb11, feb10);
  const withoutFebruary = ROWS.filter(([day]) => !day.startsWith('2027-02'));
  assert.equal(await renderUsage({ count: true, analytics: 'dashboard', usage: await usageAt(withoutFebruary, FEB_10) }), feb10);
});

test('U1: before any host is listed, every website counts toward the floor, the anchor among the three', async () => {
  const two = await usageAt([['2026-12-02', 'example.net', 4], ['2026-12-03', IDN, 4]], FEB_10);
  const three = await usageAt([['2026-12-01', ANCHOR, 4], ['2026-12-02', 'example.net', 4], ['2026-12-03', IDN, 4]], FEB_10);
  assert.equal(two.state === 'months' && two.rows.at(-1)!.lookups, null);
  assert.equal(three.state === 'months' && three.rows.at(-1)!.lookups, 12);
});

test('U1 and U5: /privacy with the count on prints no total and no counted day', () => {
  const totals = { firstDay: '2026-11-27', lastDay: '2026-11-28', lookups: 98765 };
  for (const analytics of [null, ANALYTICS_ON, ANALYTICS_DASHBOARD]) {
    const html = markup(createElement(PrivacyStatement, { analytics, lookupCount: { totals } }));
    for (const form of ['98765', '98,765', 'November 27, 2026', 'November 28, 2026', '2026-11-27', '2026-11-28']) {
      assert.ok(!html.includes(form), form);
    }
    assert.equal(html, markup(createElement(PrivacyStatement, { analytics, lookupCount: { totals: null } })));
  }
});

// --- Item 3: the page's decision on a failed read --------------------------------------

test('a failed read renders "unavailable" at build, and throws at a regeneration', async () => {
  const { usageForPage } = await usageModule();
  assert.deepEqual(usageForPage(null, FEB_10, true), { state: 'unavailable' });
  assert.throws(() => usageForPage(null, FEB_10, false), /months read failed/);
  assert.deepEqual(usageForPage([], FEB_10, false), { state: 'none-yet' });
  const page = source('app/usage/page.tsx');
  assert.match(page, /storedUsageForPage\(await lookupStoredUsage\(\), Date\.now\(\), process\.env\.NEXT_PHASE === PHASE_PRODUCTION_BUILD\)/);
  assert.match(page, /^export const revalidate = 3600;$/m);
});

// --- U2: no hostname on /usage --------------------------------------------------------

/** Every form of a host a page could carry: plain, Unicode, punycode, percent-encoded. */
function hostForms(host: string): string[] {
  const unicode = domainToUnicode(host);
  return [...new Set([host, unicode, encodeURIComponent(unicode), host.replace(/^xn--/, 'XN--')])];
}
function hostsIn(html: string, hosts: string[]): string[] {
  const haystacks = [html.toLowerCase(), text(html).toLowerCase(), decodeURIComponentSafe(html).toLowerCase()];
  return hosts.flatMap((h) => hostForms(h)).filter((form) => haystacks.some((s) => s.includes(form.toLowerCase())));
}
function decodeURIComponentSafe(s: string): string {
  return s.replace(/(%[0-9a-f]{2})+/gi, (m) => {
    try {
      return decodeURIComponent(m);
    } catch {
      return m;
    }
  });
}

test('U2: the search finds a host planted in each form', () => {
  const page = '<p data-statement="usage-intro">How many times</p>';
  for (const host of [ANCHOR, ...HOSTS]) {
    for (const form of [...hostForms(host), host.toUpperCase()]) {
      const planted = page.replace('How many', `How ${form} many`);
      assert.deepEqual(hostsIn(planted, [host]).length > 0, true, form);
    }
  }
  assert.deepEqual(hostForms(IDN), [IDN, 'bücher.example.com', 'b%C3%BCcher.example.com', 'XN--bcher-kva.example.com']);
});

test('U2: /usage names no host, in every state', async () => {
  for (const [label, cfg] of await allStates()) {
    const html = await renderUsage(cfg);
    assert.deepEqual(hostsIn(html, [ANCHOR, ...HOSTS]), [], label);
  }
});

// --- U4: the count off, and the dashboard unset ----------------------------------------

test('U4: with the count off, only the count-off sentence of the count\'s words, no table and no digit', async () => {
  const { usageMetadata } = await usageComponent();
  for (const analytics of ['off', 'on', 'dashboard'] as const) {
    const html = await renderUsage({ count: false, analytics });
    const own = ['usage-count-off', 'usage-eyebrow', 'usage-heading-lookups'];
    const dashboard = analytics === 'dashboard' ? ['usage-analytics-link', 'usage-dashboard', 'usage-dashboard-heading'] : [];
    assert.deepEqual(ids(html), [...own, ...dashboard].sort(), analytics);
    assert.doesNotMatch(html, /<table/);
    const content = text(html).replace(dashboardLabel(DASHBOARD), '');
    assert.doesNotMatch(content, /\d/, analytics);
  }
  assert.deepEqual(usageMetadata(false), { title: 'Usage' });
});

test('U4: with analytics off, or the dashboard unset, no dashboard section and no plausible.io', async () => {
  for (const [label, cfg] of await allStates()) {
    if (cfg.analytics === 'dashboard') continue;
    const html = await renderUsage(cfg);
    assert.doesNotMatch(html, /usage-dashboard-heading|usage-dashboard|usage-analytics-link/, label);
    assert.doesNotMatch(html, /plausible\.io/i, label);
  }
});

// --- U5: every word served is a ruled word, by id ---------------------------------------

test('U5: the page\'s title and description', async () => {
  const { usageMetadata } = await usageComponent();
  assert.deepEqual(usageMetadata(true), { title: WORDS['usage-meta-title'].text, description: WORDS['usage-meta-description'].text });
  assert.deepEqual(usageMetadata(false), { title: WORDS['usage-meta-title'].text });
});

test('U5: /usage serves the ids its conditions give, each as ruled, in every state', async () => {
  const seen = new Set<string>();
  for (const [label, cfg] of await allStates()) {
    const html = await renderUsage(cfg);
    const expected = expectedUsageIds(cfg);
    assert.deepEqual(ids(html), expected, label);
    for (const id of expected) {
      assertServedAsRuled(html, id, VARS);
      seen.add(id);
    }
    // No word outside the statements: everything with text sits inside a ruled element.
    let rest = html;
    for (const id of expected) for (const el of elements(html, id)) rest = rest.replace(el, '');
    rest = rest.replace(/<td class="py-2">(January 2027|December 2026|November 2026)<\/td>/g, '');
    rest = rest.replace(/<td class="py-2 text-right">[\d,]+<\/td>/g, '');
    assert.equal(text(rest), '', `${label}: words outside a statement`);
  }
  // Every /usage id but the two in metadata is served in some state.
  const all = Object.keys(WORDS).filter((id) => id.startsWith('usage-') && !id.startsWith('usage-meta-'));
  assert.deepEqual([...seen].sort(), all.sort());
});

// The ids /privacy serves at the base, by analytics state, with the count on (F11): 23 in all.
const PRIVACY_BASE: Record<string, string[]> = {
  off: ['serves', 'hosting', 'verify-where', 'verify-fetches', 'verify-requests', 'verify-input', 'verify-links', 'verify-count', 'verify-locally', 'storage', 'other-sites', 'lookups', 'lookup-totals'],
};
PRIVACY_BASE.on = [
  ...PRIVACY_BASE.off,
  'storage-no-storage',
  'analytics-refused',
  'analytics-what',
  'analytics-redaction',
  'analytics-vendor',
  'analytics-objection',
  'analytics-objection-refused',
  'analytics-objection-no-storage',
  'analytics-choice',
];
PRIVACY_BASE.dashboard = [...PRIVACY_BASE.on, 'analytics-dashboard'];

function longDay(day: string): string {
  return new Date(`${day}T00:00:00Z`).toLocaleDateString('en-US', { year: 'numeric', month: 'long', day: 'numeric', timeZone: 'UTC' });
}

test('U5 and T2: /privacy with the count serves lookups-listed, lookup-defined and privacy-last-changed as ruled, and retires four', () => {
  const date = privacyModule.PRIVACY_LAST_CHANGED;
  assert.match(String(date), /^\d{4}-\d{2}-\d{2}$/, 'PRIVACY_LAST_CHANGED is a UTC day');
  assert.equal(longDay('2026-12-04'), 'December 4, 2026');
  const vars = { 'cli-url': CLI_URL, date: longDay(String(date)) };
  const configs = { off: null, on: ANALYTICS_ON, dashboard: ANALYTICS_DASHBOARD } as const;
  for (const [state, analytics] of Object.entries(configs)) {
    const html = markup(createElement(PrivacyStatement, { analytics, lookupCount: { totals: null } }));
    const expected = PRIVACY_BASE[state]
      .filter((id) => id !== 'lookups' && id !== 'lookup-totals' && id !== 'serves')
      .concat(['serves-files', 'lookups-listed', 'lookup-defined', 'privacy-check-keeps', 'privacy-check-retention-latest', 'privacy-last-changed'])
      // The notice phase (ids 1a): the control's five words, inside `analytics-choice`.
      .concat(state === 'off' ? [] : ['privacy-choice-unanswered', 'privacy-choice-allowed', 'privacy-choice-not-allowed', 'privacy-choice-allow', 'privacy-choice-dont-allow']);
    assert.deepEqual(ids(html), expected.sort(), state);
    for (const id of ['lookups-listed', 'lookup-defined', 'privacy-last-changed']) assertServedAsRuled(html, id, vars);
    // The dated line sits under the intro, before the first section.
    assert.ok(html.indexOf('data-statement="privacy-last-changed"') < html.indexOf('<section'), state);
  }
  // Without the count: none of the three, and no dated line.
  const off = markup(createElement(PrivacyStatement, { analytics: null, lookupCount: null }));
  assert.doesNotMatch(off, /lookups-monthly|lookups-listed|lookup-defined|privacy-last-changed|last changed/);
});

// --- U7: the footer's "Usage" ---------------------------------------------------------

test('U7: the footer\'s last line links /usage after "Privacy" and before "Contact", only with the count', () => {
  const layout = source('app/layout.tsx');
  const footer = layout.slice(layout.indexOf('<footer'), layout.indexOf('</footer>'));
  const lines = footer.match(/<p className="text-xs">[\s\S]*?<\/p>/g) ?? [];
  const last = lines.at(-1) ?? '';
  const privacy = last.indexOf('<Link href="/privacy" className="hover:text-accent">');
  const usage = last.search(/\{SITE_LOOKUP_COUNT \? \(\s*<>\s*\{" · "\}\s*<Link href="\/usage" className="hover:text-accent">\s*Usage\s*<\/Link>\s*\{" · "\}\s*<\/>\s*\) : \(\s*" · "\s*\)\}/);
  const contact = last.indexOf('href={EXPRESS_INTEREST_URL}');
  assert.ok(privacy !== -1 && contact !== -1, 'the line holds Privacy and Contact');
  assert.ok(usage > privacy && usage < contact, 'Usage, under SITE_LOOKUP_COUNT, after Privacy and before Contact');
  assert.equal((layout.match(/href="\/usage"/g) ?? []).length, 1, 'one Usage link in the layout');
  assert.equal(WORDS['footer-usage-link'].links?.[0].href, '/usage');
  assert.equal(WORDS['footer-usage-link'].text, 'Usage');
});
