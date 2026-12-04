// typedstandards#188, phase T2 of TS-INDEX: what `/publishers`, its machine-readable
// file and `/usage` read and print.
//
// WHAT IS DRIVEN.
//   - I1: `/publishers` rendered from a store the test gives, in the alphabet's order
//     of display names where the order by count differs.
//   - I3: an undeclared host in the store, an IDN, appears in no form on any surface
//     that prints from the count; the declared host's count does.
//   - I7, I10: the machine-readable file, and the builds without the count.
//   - I14: the stored months — the rule of three over unlisted days, stored once,
//     printed from the store; before any listing equal to U's rule; item 7's
//     `unavailable` between the deploy and the first run.
//   - P1: `/privacy` reads no total.
//
// The new modules are loaded through specifiers the type checker does not resolve,
// so on the base each test fails at its import, and every commit type-checks.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { domainToUnicode } from 'node:url';
import { createElement, type FunctionComponent } from 'react';
import { markup, source } from './tsx-render.test-support.ts';
import { memoryDb, type LookupRow, type Statements } from './publisher-db.test-support.ts';

/* eslint-disable @typescript-eslint/no-explicit-any */
type Mod = Record<string, any>;
type Component = FunctionComponent<Record<string, unknown>>;
const INDEX_MODULE = './publisher-index.ts';
const CHECK_MODULE = './publisher-check.ts';
const COUNT_MODULE = './lookup-count.ts';
const PUBLISHERS_COMPONENT = '@/components/PublishersStatement';
const USAGE_COMPONENT = '@/components/UsageStatement';

async function index(): Promise<Mod> {
  return (await import(INDEX_MODULE)) as Mod;
}
async function statements(): Promise<Statements> {
  const c = (await import(CHECK_MODULE)) as Mod;
  const i = await index();
  return {
    HOSTS_SQL: c.HOSTS_SQL,
    UPSERT_HOST_SQL: c.UPSERT_HOST_SQL,
    LISTED_DAYS_SQL: c.LISTED_DAYS_SQL,
    DELETE_REMOVED_SQL: c.DELETE_REMOVED_SQL,
    STORE_MONTH_SQL: c.STORE_MONTH_SQL,
    LISTED_SQL: i.LISTED_SQL,
    HOST_COUNTS_SQL: i.HOST_COUNTS_SQL,
    STORED_MONTHS_SQL: i.STORED_MONTHS_SQL,
    FIRST_DAY_SQL: i.FIRST_DAY_SQL,
  };
}
async function publishersComponent(): Promise<Component> {
  const mod = (await import(PUBLISHERS_COMPONENT)) as Record<string, Component>;
  assert.equal(typeof mod.PublishersStatement, 'function');
  return mod.PublishersStatement;
}

const ANCHOR = 'civicaitools.org';
const IDN = 'xn--bcher-kva.example.com';

/** A listed host as the store holds it. */
function listedRow(origin: string, displayName: string, over: Record<string, unknown> = {}) {
  return {
    origin,
    listed_day: '2026-12-01',
    checked_day: '2026-12-12',
    good_day: '2026-12-12',
    latest_result: 'passed',
    withdrawn: false,
    withdrawn_node_ids: [],
    display_name: displayName,
    records_list: null,
    filter_policy: null,
    governance: null,
    ...over,
  };
}

async function dbWith(rows: ReturnType<typeof listedRow>[], lookups: LookupRow[]) {
  const db = memoryDb(await statements(), lookups);
  for (const r of rows) db.hosts.set(r.origin, r);
  return db;
}

const DEC_12 = Date.UTC(2026, 11, 12, 12, 0, 0);

async function readAt(db: ReturnType<typeof memoryDb>, now = DEC_12) {
  const { publisherIndexStore, readPublishers } = await index();
  return readPublishers(publisherIndexStore(db.query), now);
}

async function renderPublishers(publishers: unknown, lookupCount = true): Promise<string> {
  const PublishersStatement = await publishersComponent();
  return markup(createElement(PublishersStatement, { lookupCount, publishers }));
}

function text(html: string): string {
  return html
    .replace(/<[^>]+>/g, ' ')
    .replace(/&#x27;/g, "'")
    .replace(/&quot;/g, '"')
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/\s+/g, ' ')
    .trim();
}

// --- I1 -------------------------------------------------------------------------------

test('I1: /publishers lists in the alphabet\'s order of display names, never by count', async () => {
  const db = await dbWith(
    [
      listedRow('https://zeta.example.org', 'Zeta Archive'),
      listedRow('https://alpha.example.net', 'alpha Records'),
      listedRow('https://mid.example.com', 'Middle Office'),
    ],
    [
      ['2026-12-05', 'zeta.example.org', 900],
      ['2026-12-05', 'mid.example.com', 50],
      ['2026-12-05', 'alpha.example.net', 7],
    ],
  );
  const publishers = await readAt(db);
  assert.deepEqual(publishers.publishers.map((p: any) => p.displayName), ['alpha Records', 'Middle Office', 'Zeta Archive']);
  const byCount = [...publishers.publishers].sort((a: any, b: any) => b.counts.sinceListed - a.counts.sinceListed).map((p: any) => p.displayName);
  assert.notDeepEqual(byCount, publishers.publishers.map((p: any) => p.displayName), 'the fixture\'s two orders differ');
  const html = await renderPublishers(publishers);
  const order = ['alpha Records', 'Middle Office', 'Zeta Archive'].map((n) => html.indexOf(`>${n}<`));
  assert.ok(order.every((at) => at > 0) && order[0] < order[1] && order[1] < order[2], 'rows follow the display name');
  for (const n of ['900', '50', '7']) assert.ok(text(html).includes(n), n);
  const page = source('app/publishers/page.tsx');
  assert.match(page, /^export const revalidate = 3600;$/m);
  assert.match(page, /publishersForPage\(await lookupPublishers\(now\), process\.env\.NEXT_PHASE === PHASE_PRODUCTION_BUILD\)/);
});

test('I1: a failed read renders "unavailable" at build and throws at a regeneration', async () => {
  const { publishersForPage } = await index();
  assert.deepEqual(publishersForPage(null, true), { state: 'unavailable' });
  assert.throws(() => publishersForPage(null, false), /read failed/);
  assert.deepEqual(publishersForPage({ state: 'empty' }, false), { state: 'empty' });
});

// --- I3: no undeclared host, in any encoding ---------------------------------------------

function hostForms(host: string): string[] {
  const unicode = domainToUnicode(host);
  return [...new Set([host, unicode, encodeURIComponent(unicode), host.replace(/^xn--/, 'XN--')])];
}
function decodeSafe(s: string): string {
  return s.replace(/(%[0-9a-f]{2})+/gi, (m) => {
    try {
      return decodeURIComponent(m);
    } catch {
      return m;
    }
  });
}
function hostsIn(served: string, hosts: string[]): string[] {
  const haystacks = [served.toLowerCase(), text(served).toLowerCase(), decodeSafe(served).toLowerCase()];
  return hosts.flatMap((h) => hostForms(h)).filter((form) => haystacks.some((s) => s.includes(form.toLowerCase())));
}

test('I3: the search finds an undeclared host planted in each form, in a copy of each surface', async () => {
  const db = await dbWith([listedRow('https://records.example.org', 'Example Records')], [['2026-12-05', 'records.example.org', 3]]);
  const publishers = await readAt(db);
  const { indexFile } = await index();
  const surfaces = [await renderPublishers(publishers), JSON.stringify(indexFile(publishers.publishers), null, 2)];
  for (const served of surfaces) {
    for (const form of [...hostForms(IDN), IDN.toUpperCase(), 'B%C3%BCCHER.example.com']) {
      const planted = served.replace('Example Records', `Example Records ${form}`);
      assert.ok(hostsIn(planted, [IDN]).length > 0, form);
    }
  }
});

test('I3: the store holds a declared and an undeclared host; /publishers and the file carry the declared one\'s count, /usage neither name, and none carries the undeclared host', async () => {
  const lookups: LookupRow[] = [
    ['2026-11-10', IDN, 4321],
    ['2026-11-11', 'records.example.org', 77],
    ['2026-11-12', 'other.example.net', 5],
    ['2026-11-13', ANCHOR, 6],
    ['2026-12-05', IDN, 8765],
    ['2026-12-05', 'records.example.org', 23],
  ];
  const db = await dbWith([listedRow('https://records.example.org', 'Example Records', { listed_day: '2026-11-01' })], lookups);
  const publishers = await readAt(db);
  const { indexFile, usageFromStored, publisherIndexStore } = await index();
  const page = await renderPublishers(publishers);
  const file = JSON.stringify(indexFile(publishers.publishers), null, 2);
  assert.ok(page.includes('https://records.example.org') && file.includes('"origin": "https://records.example.org"'));
  assert.ok(text(page).includes('100') && file.includes('"lookupsSinceListed": 100'), 'the declared host\'s count');
  // /usage from the store the check keeps.
  const { runDailyCheck } = (await import(CHECK_MODULE)) as Mod;
  await runDailyCheck({ query: db.query, entries: ['https://records.example.org'], now: Date.UTC(2027, 0, 2), check: async (e: unknown) => ({ origin: e, outcome: { kind: 'not-fetched', refusal: { id: 'refuse-not-fetched', text: '' } } }) });
  const store = publisherIndexStore(db.query);
  const usage = usageFromStored(await store.storedMonths(), await store.firstDay(), Date.UTC(2027, 0, 2));
  const UsageStatement = ((await import(USAGE_COMPONENT)) as Record<string, Component>).UsageStatement;
  const usagePage = markup(createElement(UsageStatement, { analytics: null, usage }));
  for (const [label, served] of [['/publishers', page], ['the file', file], ['/usage', usagePage]] as const) {
    assert.deepEqual(hostsIn(served, [IDN]), [], `${label}: the undeclared host`);
    assert.deepEqual(hostsIn(served, ['other.example.net']), [], `${label}: another undeclared host`);
    for (const n of [4321, 8765]) assert.ok(!served.includes(String(n)) && !served.includes(n.toLocaleString('en-US')), `${label}: ${n}`);
  }
  assert.deepEqual(hostsIn(usagePage, ['records.example.org', ANCHOR]), [], '/usage names no host');
});

// --- I7, I10: the file, and the builds without the count ----------------------------------

test('I7: the file carries the page\'s list, a version, the shared-domain list and the three ruled string fields', async () => {
  const db = await dbWith(
    [
      listedRow('https://records.example.org', 'Example Records', { records_list: 'https://records.example.org/records.json', filter_policy: 'http://records.example.org/policy' }),
      listedRow('https://archive.example.net', 'Archive', { latest_result: 'failed', good_day: '2026-12-10' }),
    ],
    [['2026-12-05', 'records.example.org', 12], ['2026-12-05', 'archive.example.net', 30]],
  );
  const { indexFile, INDEX_FILE_WORDS } = await index();
  const publishers = await readAt(db);
  const file = indexFile(publishers.publishers);
  assert.deepEqual(Object.keys(file), ['version', 'index', 'informational', 'counts', 'noNumber', 'sharedDomains', 'publishers']);
  assert.equal(file.version, 1);
  assert.deepEqual(file.sharedDomains, ['github.io']);
  assert.deepEqual(file.publishers, [
    { origin: 'https://archive.example.net', displayName: 'Archive', listedDay: '2026-12-01', lastChecked: '2026-12-12' },
    {
      origin: 'https://records.example.org',
      displayName: 'Example Records',
      listedDay: '2026-12-01',
      lastChecked: '2026-12-12',
      lookupsLast30Days: 12,
      lookupsSinceListed: 12,
      recordsList: 'https://records.example.org/records.json',
    },
  ]);
  assert.equal(file.informational, INDEX_FILE_WORDS.informational);
  // Build N: an empty list, the informational field, and no count words.
  const n = indexFile(null);
  assert.deepEqual(n, { version: 1, index: 'https://typedstandards.org', informational: INDEX_FILE_WORDS.informational, sharedDomains: ['github.io'], publishers: [] });
  const route = source('app/.well-known/typed-publisher-index.json/route.ts');
  assert.match(route, /"access-control-allow-origin": "\*"/);
  assert.match(route, /"access-control-allow-methods": "GET, OPTIONS"/);
  assert.match(route, /export function OPTIONS\(\)/);
  assert.match(route, /"access-control-max-age": "86400"/);
  assert.match(route, /JSON\.stringify\(body, null, 2\) \+ "\\n"/);
  // Cached as the directory's file is: five minutes at the CDN.
  const directory = source('app/.well-known/typed-host-directory.json/route.ts');
  const cache = /"cache-control": "([^"]+)"/.exec(directory)?.[1];
  assert.equal(cache, 'public, max-age=300, s-maxage=300, stale-while-revalidate=86400');
  assert.ok(route.includes(`"cache-control": "${cache}"`), 'the file\'s cache-control is the directory\'s');
});

test('I10: without the count, /publishers carries the every-build statements and publishers-no-database, and no column, count word, digit or host', async () => {
  for (const html of [await renderPublishers(null, false)]) {
    const ids = [...new Set([...html.matchAll(/data-statement="([^"]+)"/g)].map((m) => m[1]))].sort();
    assert.deepEqual(ids, [
      'publishers-declare-link',
      'publishers-eyebrow',
      'publishers-heading',
      'publishers-listing-unvouched',
      'publishers-no-database',
      'publishers-not-verifier',
      'publishers-preamble',
      'publishers-preamble-lead',
      'publishers-preamble-plain',
    ]);
    const content = text(html).replace('section 5.1', 'section');
    assert.doesNotMatch(content, /\d/);
    assert.doesNotMatch(html, /publishers-col-|Last 30 days|Since listed/);
    assert.deepEqual(hostsIn(html, [ANCHOR, 'records.example.org']), []);
  }
});

// --- I4: the reader's text, pinned ------------------------------------------------------

test('I4: the per-host reader and the storing statement, pinned by their text', async () => {
  const { HOST_COUNTS_SQL } = await index();
  const { STORE_MONTH_SQL } = (await import(CHECK_MODULE)) as Mod;
  assert.equal(
    HOST_COUNTS_SQL,
    "SELECT h.host, to_char(h.listed, 'YYYY-MM-DD') AS listed_day, " +
      'coalesce(sum(c.lookups) FILTER (WHERE c.day >= greatest(h.listed, $3::date)), 0)::text AS last_30, ' +
      'coalesce(sum(c.lookups), 0)::text AS since_listed ' +
      'FROM (SELECT DISTINCT u.host, u.listed FROM unnest($1::text[], $2::date[]) AS u(host, listed)) AS h ' +
      'LEFT JOIN lookup_counts c ON c.host = h.host AND c.day >= h.listed ' +
      'GROUP BY h.host, h.listed',
  );
  assert.equal(
    STORE_MONTH_SQL,
    'WITH kept AS (INSERT INTO usage_months (month, lookups, shown) ' +
      'SELECT $1::text, coalesce(sum(c.lookups), 0), count(DISTINCT c.host) FILTER (WHERE l.host IS NULL) >= $4::integer ' +
      'FROM lookup_counts c LEFT JOIN publisher_listed_days l ON l.day = c.day AND l.host = c.host ' +
      'WHERE c.day >= $2::date AND c.day < $3::date ON CONFLICT (month) DO NOTHING RETURNING month) ' +
      'DELETE FROM publisher_listed_days WHERE day >= $2::date AND day < $3::date',
  );
  // The reader names a host only through the hosts it is given.
  assert.doesNotMatch(HOST_COUNTS_SQL.replace(/\bh\.host\b|\bu\.host\b|\bc\.host\b|AS u\(host, listed\)/g, ''), /\bhost\b/);
});

// --- I14: the rule of three, from the store -------------------------------------------

const MONTH = (y: number, m: number, d = 1) => Date.UTC(y, m - 1, d, 4, 17);

async function storeRun(db: ReturnType<typeof memoryDb>, now: number, entries: string[] = [], outcome: (origin: string) => unknown = () => ({ kind: 'not-fetched', refusal: { id: 'refuse-not-fetched', text: '' } })) {
  const { runDailyCheck } = (await import(CHECK_MODULE)) as Mod;
  return runDailyCheck({ query: db.query, entries, now, check: async (e: string) => ({ origin: e, outcome: outcome(e) }) });
}
async function usageOf(db: ReturnType<typeof memoryDb>, now: number) {
  const { publisherIndexStore, usageFromStored } = await index();
  const store = publisherIndexStore(db.query);
  return usageFromStored(await store.storedMonths(), await store.firstDay(), now);
}

test('I14: the first run stores every month that ended before it; before any listing the stored rule equals U\'s', async () => {
  const { sqlLookupStore, usageByMonth, MONTHS_SQL } = (await import(COUNT_MODULE)) as Mod;
  const fixtures: LookupRow[][] = [
    [['2026-11-29', ANCHOR, 4000], ['2026-11-30', 'records.example.org', 817], ['2026-12-01', ANCHOR, 1000], ['2026-12-14', 'example.net', 1500], ['2026-12-31', IDN, 453], ['2027-02-01', 'records.example.org', 3000], ['2027-02-10', IDN, 271]],
    [['2026-12-01', ANCHOR, 5], ['2026-12-02', 'example.net', 6], ['2026-12-03', IDN, 7]],
    [['2026-12-02', 'example.net', 4], ['2026-12-03', IDN, 4]],
    [['2027-02-01', ANCHOR, 9]],
    [],
  ];
  const FEB_10 = Date.UTC(2027, 1, 10, 12);
  for (const rows of fixtures) {
    const db = memoryDb(await statements(), rows);
    const report = await storeRun(db, FEB_10);
    const months = await sqlLookupStore(async () => {
      const by = new Map<string, { first: string; sum: number; hosts: Set<string> }>();
      for (const [day, host, n] of rows) {
        const m = by.get(day.slice(0, 7)) ?? { first: day, sum: 0, hosts: new Set<string>() };
        m.first = day < m.first ? day : m.first;
        m.sum += n;
        m.hosts.add(host);
        by.set(day.slice(0, 7), m);
      }
      return [...by.keys()].sort().map((month) => ({ month, first_day: by.get(month)!.first, lookups: String(by.get(month)!.sum), websites: String(by.get(month)!.hosts.size) }));
    }).months();
    assert.ok(typeof MONTHS_SQL === 'string');
    assert.deepEqual(await usageOf(db, FEB_10), usageByMonth(months, FEB_10), JSON.stringify(rows));
    const finished = [...new Set(rows.map(([d]) => d.slice(0, 7)))].filter((m) => m < '2027-02');
    if (finished.length) assert.equal(report.monthsStored[0], finished.sort()[0]);
  }
});

test('I14: a month is published only when three websites have lookups on days they were not listed; a listing\'s days are kept until the month is stored', async () => {
  const db = memoryDb(await statements(), [
    ['2026-12-02', 'records.example.org', 10],
    ['2026-12-20', 'records.example.org', 10],
    ['2026-12-05', 'a.example.net', 1],
    ['2026-12-06', 'b.example.net', 1],
  ]);
  const listedOutcome = { kind: 'passed', nodeId: 'ab'.repeat(32), withdrawn: false, displayName: 'Example Records', recordsList: null, filterPolicy: null, governance: null };
  // Listed on December 10 and checked daily to the 31st: records.example.org's only unlisted day is the 2nd.
  for (let d = 10; d <= 31; d++) await storeRun(db, MONTH(2026, 12, d), ['https://records.example.org'], () => listedOutcome);
  assert.ok(db.listedDays.has('2026-12-20 records.example.org'));
  await storeRun(db, MONTH(2027, 1, 1), ['https://records.example.org'], () => listedOutcome);
  assert.deepEqual(db.months.get('2026-12'), { lookups: 22, shown: true }, 'three websites on unlisted days: shown');
  assert.equal([...db.listedDays].some((k) => k.startsWith('2026-12')), false, 'December\'s listed days are removed once its total is kept');
});

test('I14: a host listed for part of a month, then withdrawn or removed, does not count toward the floor for its listed days; a failing host stays listed', async () => {
  for (const ending of ['withdrawn', 'removed', 'failing'] as const) {
    const db = memoryDb(await statements(), [
      ['2026-12-15', 'records.example.org', 10],
      ['2026-12-05', 'a.example.net', 1],
      ['2026-12-06', 'b.example.net', 1],
    ]);
    const passed = { kind: 'passed', nodeId: 'ab'.repeat(32), withdrawn: false, displayName: 'Example Records', recordsList: null, filterPolicy: null, governance: null };
    for (let d = 10; d <= 20; d++) await storeRun(db, MONTH(2026, 12, d), ['https://records.example.org'], () => passed);
    const after =
      ending === 'withdrawn'
        ? { entries: ['https://records.example.org'], outcome: () => ({ ...passed, withdrawn: true }) }
        : ending === 'removed'
          ? { entries: [], outcome: () => passed }
          : { entries: ['https://records.example.org'], outcome: () => ({ kind: 'failed', refusal: { id: 'refuse-key-inactive', text: '' } }) };
    await storeRun(db, MONTH(2026, 12, 21), after.entries, after.outcome);
    await storeRun(db, MONTH(2027, 1, 2), after.entries, after.outcome);
    assert.deepEqual(db.months.get('2026-12'), { lookups: 12, shown: false }, `${ending}: two unlisted websites`);
  }
});

test('I14: once stored, a month changes for no later declaration, withdrawal, removal or listing again', async () => {
  const rows: LookupRow[] = [['2026-12-05', 'records.example.org', 10], ['2026-12-05', 'a.example.net', 1], ['2026-12-06', 'b.example.net', 1]];
  const passed = { kind: 'passed', nodeId: 'ab'.repeat(32), withdrawn: false, displayName: 'Example Records', recordsList: null, filterPolicy: null, governance: null };
  const db = memoryDb(await statements(), rows);
  await storeRun(db, MONTH(2027, 1, 2), ['https://records.example.org'], () => passed);
  const before = JSON.stringify(await usageOf(db, MONTH(2027, 1, 5)));
  assert.deepEqual(db.months.get('2026-12'), { lookups: 12, shown: true });
  for (const [entries, outcome] of [
    [['https://records.example.org', 'https://a.example.net'], () => passed],
    [['https://records.example.org'], () => ({ ...passed, withdrawn: true })],
    [[], () => passed],
    [['https://records.example.org'], () => ({ ...passed, nodeId: 'cd'.repeat(32) })],
  ] as const) {
    await storeRun(db, MONTH(2027, 1, 3), [...entries], outcome as () => unknown);
    assert.equal(JSON.stringify(await usageOf(db, MONTH(2027, 1, 5))), before);
  }
});

test('I14 and item 7: between the deploy and the first run, /usage renders usage-unavailable; after it, the stored months', async () => {
  const { usageFromStored, storedUsageForPage } = await index();
  const JAN_2 = MONTH(2027, 1, 2);
  assert.deepEqual(usageFromStored([], '2026-11-29', JAN_2), { state: 'unavailable' }, 'finished months have lookups, none stored');
  assert.deepEqual(usageFromStored([], '2027-01-01', JAN_2), { state: 'none-yet' }, 'only the month in progress');
  assert.deepEqual(usageFromStored([], null, JAN_2), { state: 'none-yet' }, 'nothing counted');
  assert.deepEqual(storedUsageForPage(null, JAN_2, true), { state: 'unavailable' });
  assert.throws(() => storedUsageForPage(null, JAN_2, false), /stored months read failed/);
  const UsageStatement = ((await import(USAGE_COMPONENT)) as Record<string, Component>).UsageStatement;
  const html = markup(createElement(UsageStatement, { analytics: null, usage: usageFromStored([], '2026-11-29', JAN_2) }));
  assert.match(html, /<p data-statement="usage-unavailable">The totals could not be read just now\. Try again later\.<\/p>/);
  // A withheld total never leaves the reader; the month in progress is not printed.
  const stored = [
    { month: '2026-11', lookups: 4817, shown: false },
    { month: '2026-12', lookups: 2953, shown: true },
    { month: '2027-01', lookups: 6271, shown: true },
  ];
  assert.deepEqual(usageFromStored(stored, '2026-11-29', JAN_2), {
    state: 'months',
    rows: [{ month: '2026-12', lookups: 2953 }, { month: '2026-11', lookups: null }],
    firstDay: '2026-11-29',
  });
});

test('I14: /usage, /privacy and the file print no running, sliding or all-time total across all websites', async () => {
  const { indexFile } = await index();
  for (const key of Object.keys(indexFile([]))) assert.doesNotMatch(key, /total|month/i);
  const lib = source('lib/publisher-index.ts');
  const fileFn = lib.slice(lib.indexOf('export function indexFile'), lib.indexOf('// --- /usage'));
  assert.doesNotMatch(fileFn, /storedMonths|STORED_MONTHS_SQL|FIRST_DAY_SQL/, 'the file reads no month');
  // /usage prints finished months only, from the stored rows; /privacy prints none (usage.test.ts U1).
  assert.doesNotMatch(source('components/UsageStatement.tsx'), /total\b.*all time|running/i);
});

// --- P1 ---------------------------------------------------------------------------------

test('P1: /privacy reads no totals: no lookupTotals, no store read, no revalidate', () => {
  const page = source('app/privacy/page.tsx');
  assert.doesNotMatch(page, /lookupTotals/);
  assert.doesNotMatch(page, /count-lookup|siteLookupStore|sitePublisher|await /);
  assert.doesNotMatch(page, /revalidate/);
  assert.match(page, /lookupCount=\{SITE_LOOKUP_COUNT \? \{\} : null\}/);
});
