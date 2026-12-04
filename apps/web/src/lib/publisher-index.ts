/**
 * The publisher index (typedstandards#188, phase T2 of TS-INDEX): what
 * `/publishers`, its machine-readable file and `/usage` read. Nothing here
 * writes: the daily check (`publisher-check.ts`) is the one writer of the
 * index's tables (`apps/web/publisher-index.sql`).
 *
 * WHAT IS READ.
 *   - The listed hosts: each origin the check has listed and that has not
 *     withdrawn, with what the last good check read from its declaration.
 *   - Each listed host's count, by the per-host reader (`HOST_COUNTS_SQL`): the
 *     lookups of `lookup_counts` under the declared origin's hostname, exactly,
 *     from its listed day on. The statement takes the hosts and their listed days
 *     as parameters, so it returns a row for no other host.
 *   - The stored months (`STORED_MONTHS_SQL`): each finished month's total and
 *     whether it is published, kept once by the check after the month ends.
 *     `/usage` prints a finished month from its stored row, never a withheld
 *     total.
 *
 * Days are UTC days, `YYYY-MM-DD`, read with `to_char`, so no session time zone
 * moves them.
 */

import { USAGE_MIN_WEBSITES, utcDay, type Usage, type UsageRow } from './lookup-count.ts';

/** This index's own origin: what a declaration's `listIn` names to ask for it. */
export const INDEX_ORIGIN = 'https://typedstandards.org';

/** The domains whose sites share one origin among tenants told apart by path
 *  (spec §8.15.4 rule 1): a host whose name is one, or ends in `.` and one, is
 *  refused. Published as a field of the machine-readable file. */
export const SHARED_DOMAINS: readonly string[] = ['github.io'];

/** Where a host serves its declaration (spec §8.15.3). */
export const DECLARATION_PATH = '/.well-known/typed-host.json';

/** The machine-readable file's address on this site (W0-13). */
export const INDEX_FILE_PATH = '/.well-known/typed-publisher-index.json';

/** The how-to page's address on this site (W0-14, W0-15, W0-16). */
export const HOW_TO_PATH = '/publishers/declare';

/** The declared-hosts file, from the repository's root. */
export const DECLARED_HOSTS_FILE = 'apps/web/declared-hosts.json';

/** The machine-readable file's format version. */
export const INDEX_FILE_VERSION = 1;

/** How many UTC days "Last 30 days" covers: the current UTC day and the 29 before it. */
export const LAST_DAYS = 30;

/** The latest check's result: it passed rules 1 to 5; the declaration or the key
 *  registry could not be fetched; or the declaration was fetched and did not pass. */
export type CheckResult = 'passed' | 'not-fetched' | 'failed';

/** One listed host as the store holds it. */
export interface ListedHost {
  origin: string;
  listedDay: string;
  checkedDay: string;
  goodDay: string | null;
  result: CheckResult;
  displayName: string;
  recordsList: string | null;
  filterPolicy: string | null;
  governance: string | null;
}

/** A host's two counts: the last 30 days and since its listed day. */
export interface HostCounts {
  last30: number;
  sinceListed: number;
}

/** A finished month as the check stored it. */
export interface StoredMonth {
  month: string;
  lookups: number;
  shown: boolean;
}

type Query = (text: string, params: unknown[]) => Promise<Record<string, unknown>[]>;

/** The listed hosts: listed, and not withdrawn. */
export const LISTED_SQL =
  "SELECT origin, to_char(listed_day, 'YYYY-MM-DD') AS listed_day, to_char(latest_check_day, 'YYYY-MM-DD') AS checked_day, " +
  "to_char(last_good_day, 'YYYY-MM-DD') AS good_day, latest_result, display_name, records_list, filter_policy, governance " +
  'FROM publisher_hosts WHERE listed_day IS NOT NULL AND NOT withdrawn';

/**
 * The per-host reader: for each (host, listed day) given, its lookups from the
 * listed day on, and from the later of the listed day and `$3` on. It reads only
 * the hosts it is given; a host with no lookups reads 0. Each (host, listed day)
 * pair is read once, however many origins on that hostname give it.
 */
export const HOST_COUNTS_SQL =
  "SELECT h.host, to_char(h.listed, 'YYYY-MM-DD') AS listed_day, " +
  'coalesce(sum(c.lookups) FILTER (WHERE c.day >= greatest(h.listed, $3::date)), 0)::text AS last_30, ' +
  'coalesce(sum(c.lookups), 0)::text AS since_listed ' +
  'FROM (SELECT DISTINCT u.host, u.listed FROM unnest($1::text[], $2::date[]) AS u(host, listed)) AS h ' +
  'LEFT JOIN lookup_counts c ON c.host = h.host AND c.day >= h.listed ' +
  'GROUP BY h.host, h.listed';

/** The stored months, oldest first. */
export const STORED_MONTHS_SQL = 'SELECT month, lookups::text AS lookups, shown FROM usage_months ORDER BY month';

/** The first day the count holds a lookup for: it names no host and sums nothing. */
export const FIRST_DAY_SQL = "SELECT to_char(min(day), 'YYYY-MM-DD') AS first_day FROM lookup_counts";

const DAY_RE = /^\d{4}-\d{2}-\d{2}$/;
const MONTH_RE = /^\d{4}-\d{2}$/;

function str(v: unknown): string | null {
  return typeof v === 'string' && v !== '' ? v : null;
}

/** The index's reads over a parameterized query function (the Neon driver's `sql.query`). */
export function publisherIndexStore(query: Query) {
  return {
    async listed(): Promise<ListedHost[]> {
      const out: ListedHost[] = [];
      for (const row of await query(LISTED_SQL, [])) {
        const origin = str(row.origin);
        const listedDay = str(row.listed_day);
        const checkedDay = str(row.checked_day);
        const displayName = str(row.display_name);
        const result = row.latest_result;
        if (!origin || !listedDay || !DAY_RE.test(listedDay) || !checkedDay || !DAY_RE.test(checkedDay) || !displayName) continue;
        if (result !== 'passed' && result !== 'not-fetched' && result !== 'failed') continue;
        const goodDay = str(row.good_day);
        out.push({
          origin,
          listedDay,
          checkedDay,
          goodDay: goodDay && DAY_RE.test(goodDay) ? goodDay : null,
          result,
          displayName,
          recordsList: str(row.records_list),
          filterPolicy: str(row.filter_policy),
          governance: str(row.governance),
        });
      }
      return out;
    },
    /** Each listed host's counts at `today`, keyed by `countKey(host, listedDay)`. */
    async counts(hosts: { host: string; listedDay: string }[], today: string): Promise<Map<string, HostCounts>> {
      const out = new Map<string, HostCounts>();
      if (hosts.length === 0) return out;
      const rows = await query(HOST_COUNTS_SQL, [hosts.map((h) => h.host), hosts.map((h) => h.listedDay), windowStart(today)]);
      for (const row of rows) {
        const host = str(row.host);
        const listedDay = str(row.listed_day);
        const last30 = Number(row.last_30);
        const sinceListed = Number(row.since_listed);
        if (!host || !listedDay) continue;
        if (!Number.isSafeInteger(last30) || last30 < 0 || !Number.isSafeInteger(sinceListed) || sinceListed < 0) continue;
        out.set(countKey(host, listedDay), { last30, sinceListed });
      }
      return out;
    },
    async storedMonths(): Promise<StoredMonth[]> {
      const out: StoredMonth[] = [];
      for (const row of await query(STORED_MONTHS_SQL, [])) {
        const lookups = Number(row.lookups);
        if (typeof row.month !== 'string' || !MONTH_RE.test(row.month)) continue;
        if (!Number.isSafeInteger(lookups) || lookups < 0 || typeof row.shown !== 'boolean') continue;
        out.push({ month: row.month, lookups, shown: row.shown });
      }
      return out;
    },
    async firstDay(): Promise<string | null> {
      const [row] = await query(FIRST_DAY_SQL, []);
      const day = str(row?.first_day);
      return day && DAY_RE.test(day) ? day : null;
    },
  };
}

export type PublisherIndexStore = ReturnType<typeof publisherIndexStore>;

export function countKey(host: string, listedDay: string): string {
  return `${host} ${listedDay}`;
}

/** A UTC day `n` days before `day`. */
export function daysBefore(day: string, n: number): string {
  return utcDay(Date.parse(`${day}T00:00:00Z`) - n * 86_400_000);
}

/** The first day "Last 30 days" covers at `today`: the current UTC day and the 29 before it. */
export function windowStart(today: string): string {
  return daysBefore(today, LAST_DAYS - 1);
}

/** The hostname the count keys on, from a declared origin: lower case, ASCII, no port. */
export function hostOfOrigin(origin: string): string {
  return new URL(origin).hostname.replace(/\.$/, '');
}

/** Whether `value` is an absolute `https:` URL, which the page links. */
export function isHttpsAddress(value: string | null): boolean {
  if (!value) return false;
  try {
    return new URL(value).protocol === 'https:';
  } catch {
    return false;
  }
}

// --- /publishers and the machine-readable file ------------------------------------------

/** One row of `/publishers`. `counts` is `null` where the counts are not shown. */
export interface Publisher {
  origin: string;
  host: string;
  displayName: string;
  listedDay: string;
  checkedDay: string;
  goodDay: string | null;
  /** `unreachable`: the last check could not fetch the declaration or the key
   *  registry. `failed`: the last check fetched the declaration and it did not pass. */
  mark: 'unreachable' | 'failed' | null;
  counts: HostCounts | null;
  recordsList: string | null;
  filterPolicy: string | null;
  governance: string | null;
}

/**
 * What `/publishers` shows with the count on. `listed`: the hosts, in the
 * alphabet's order of their display names, never by count. `empty`: the list
 * was read and holds no host. `unavailable`: the read failed.
 */
export type Publishers =
  | { state: 'listed'; publishers: Publisher[] }
  | { state: 'empty' }
  | { state: 'unavailable' };

const COLLATOR = new Intl.Collator('en', { sensitivity: 'base' });

/** The page's rows from the listed hosts and their counts. A failing host's counts are not shown (W0-22 = C). */
export function publishersFrom(listed: ListedHost[], counts: Map<string, HostCounts>): Publishers {
  if (listed.length === 0) return { state: 'empty' };
  const publishers = listed.map((h): Publisher => {
    const host = hostOfOrigin(h.origin);
    const mark = h.result === 'not-fetched' ? 'unreachable' : h.result === 'failed' ? 'failed' : null;
    return {
      origin: h.origin,
      host,
      displayName: h.displayName,
      listedDay: h.listedDay,
      checkedDay: h.checkedDay,
      goodDay: h.goodDay,
      mark,
      counts: mark === 'failed' ? null : (counts.get(countKey(host, h.listedDay)) ?? { last30: 0, sinceListed: 0 }),
      recordsList: h.recordsList,
      filterPolicy: h.filterPolicy,
      governance: h.governance,
    };
  });
  publishers.sort((a, b) => COLLATOR.compare(a.displayName, b.displayName) || (a.origin < b.origin ? -1 : a.origin > b.origin ? 1 : 0));
  return { state: 'listed', publishers };
}

/** Read the listed hosts and their counts at `now`; `null` when a read fails. */
export async function readPublishers(store: PublisherIndexStore, now: number): Promise<Publishers> {
  const listed = await store.listed();
  if (listed.length === 0) return { state: 'empty' };
  const counts = await store.counts(
    listed.filter((h) => h.result !== 'failed').map((h) => ({ host: hostOfOrigin(h.origin), listedDay: h.listedDay })),
    utcDay(now),
  );
  return publishersFrom(listed, counts);
}

/**
 * The page's list when it renders. A failed read (`null`) renders `unavailable`
 * at build; at a regeneration it throws, so the framework keeps serving the last
 * good copy, as `usageForPage` does.
 */
export function publishersForPage(publishers: Publishers | null, building: boolean): Publishers {
  if (publishers === null) {
    if (!building) throw new Error('publisher index: read failed');
    return { state: 'unavailable' };
  }
  return publishers;
}

/** The three string fields of the machine-readable file (W0-13), as ruled. */
export const INDEX_FILE_WORDS = {
  informational:
    "Inclusion in this index is informational. Each website listed here declared itself with a signed record, and its name is the one its own declaration gives. typedstandards.org does not check that the name is true, and does not vouch for or reject any website's content. Its verifier does not read this file.",
  counts:
    'Counts are lookups on the typedstandards.org verifier only, from the day each website was listed. A count is a floor, not a measure of use.',
  noNumber: "Where a count or a month's total is not published, this file carries no number for it.",
} as const;

/**
 * The machine-readable file. Without the count (`publishers` is `null`) it
 * carries an empty list, the informational field and the version. With it, each
 * listed host in the page's order; a count only where the page shows it.
 */
export function indexFile(publishers: Publisher[] | null): Record<string, unknown> {
  const base = {
    version: INDEX_FILE_VERSION,
    index: INDEX_ORIGIN,
    informational: INDEX_FILE_WORDS.informational,
  };
  if (publishers === null) return { ...base, sharedDomains: [...SHARED_DOMAINS], publishers: [] };
  return {
    ...base,
    counts: INDEX_FILE_WORDS.counts,
    noNumber: INDEX_FILE_WORDS.noNumber,
    sharedDomains: [...SHARED_DOMAINS],
    publishers: publishers.map((p) => ({
      origin: p.origin,
      displayName: p.displayName,
      listedDay: p.listedDay,
      lastChecked: p.checkedDay,
      ...(p.counts ? { lookupsLast30Days: p.counts.last30, lookupsSinceListed: p.counts.sinceListed } : {}),
      ...(isHttpsAddress(p.recordsList) ? { recordsList: p.recordsList } : {}),
      ...(isHttpsAddress(p.filterPolicy) ? { filterPolicy: p.filterPolicy } : {}),
      ...(isHttpsAddress(p.governance) ? { governance: p.governance } : {}),
    })),
  };
}

// --- /usage: the stored months ----------------------------------------------------------

function nextMonth(month: string): string {
  const [y, m] = month.split('-').map(Number);
  return m === 12 ? `${y + 1}-01` : `${y}-${String(m + 1).padStart(2, '0')}`;
}

/**
 * `/usage`'s rows from the stored months, at a time `now`. A stored month that
 * is not published carries no total; the total never leaves this function. With
 * no month stored, a finished month that has lookups means the check has not run
 * since it ended: that renders `unavailable` (TS-INDEX item 7, ruled A), never
 * `none-yet`. `firstDay` is the first counted day, printed when the first stored
 * month began counting after its first day.
 */
export function usageFromStored(stored: StoredMonth[], firstDay: string | null, now: number): Usage {
  const current = utcDay(now).slice(0, 7);
  const finished = stored.filter((m) => m.month < current).sort((a, b) => (a.month < b.month ? -1 : 1));
  if (finished.length === 0) {
    return firstDay !== null && firstDay.slice(0, 7) < current ? { state: 'unavailable' } : { state: 'none-yet' };
  }
  const byMonth = new Map(finished.map((m) => [m.month, m]));
  const rows: UsageRow[] = [];
  const last = finished[finished.length - 1].month;
  for (let month = finished[0].month; month <= last; month = nextMonth(month)) {
    const m = byMonth.get(month);
    rows.push({ month, lookups: m && m.shown ? m.lookups : null });
  }
  rows.reverse();
  const first = firstDay !== null && firstDay.slice(0, 7) === finished[0].month && !firstDay.endsWith('-01') ? firstDay : null;
  return { state: 'months', rows, firstDay: first };
}

/** `/usage`'s rows when the page renders: a failed read is `usageForPage`'s rule. */
export function storedUsageForPage(read: { stored: StoredMonth[]; firstDay: string | null } | null, now: number, building: boolean): Usage {
  if (read === null) {
    if (!building) throw new Error('lookup count: stored months read failed');
    return { state: 'unavailable' };
  }
  return usageFromStored(read.stored, read.firstDay, now);
}

/** The rule of three, as the check stores it: re-exported for the one writer. */
export { USAGE_MIN_WEBSITES };
