// Test support, not a test: the publisher index's tables and the lookup count's,
// in memory (typedstandards#188, phase T2 of TS-INDEX). Its query function answers
// each statement the index sends, matched by its exact text, as Postgres would
// answer it over these rows; any other statement fails the test. The statements
// themselves run once on a throwaway Postgres in the phase's evidence.

import assert from 'node:assert/strict';

export interface Statements {
  HOSTS_SQL: string;
  UPSERT_HOST_SQL: string;
  LISTED_DAYS_SQL: string;
  DELETE_REMOVED_SQL: string;
  STORE_MONTH_SQL: string;
  LISTED_SQL: string;
  HOST_COUNTS_SQL: string;
  STORED_MONTHS_SQL: string;
  FIRST_DAY_SQL: string;
}

export interface HostRecord {
  origin: string;
  listed_day: string | null;
  checked_day: string;
  good_day: string | null;
  latest_result: string;
  withdrawn: boolean;
  withdrawn_node_ids: string[];
  display_name: string | null;
  records_list: string | null;
  filter_policy: string | null;
  governance: string | null;
}

export type LookupRow = [day: string, host: string, lookups: number];

export function memoryDb(sql: Statements, lookups: LookupRow[] = []) {
  const hosts = new Map<string, HostRecord>();
  const listedDays = new Set<string>();
  const months = new Map<string, { lookups: number; shown: boolean }>();
  const log: string[] = [];

  async function query(text: string, params: unknown[]): Promise<Record<string, unknown>[]> {
    log.push(text);
    switch (text) {
      case sql.HOSTS_SQL:
        return [...hosts.values()].map((h) => ({ ...h, withdrawn_node_ids: [...h.withdrawn_node_ids] }));
      case sql.UPSERT_HOST_SQL: {
        const [origin, listed, checked, good, result, withdrawn, ids, name, records, filter, governance] = params as [
          string, string | null, string, string | null, string, boolean, string[], string | null, string | null, string | null, string | null,
        ];
        assert.ok(['passed', 'not-fetched', 'failed'].includes(result), result);
        hosts.set(origin, {
          origin,
          listed_day: listed,
          checked_day: checked,
          good_day: good,
          latest_result: result,
          withdrawn,
          withdrawn_node_ids: [...ids],
          display_name: name,
          records_list: records,
          filter_policy: filter,
          governance,
        });
        return [];
      }
      case sql.LISTED_DAYS_SQL: {
        const [days, host] = params as [string[], string];
        for (const d of days) listedDays.add(`${d} ${host}`);
        return [];
      }
      case sql.DELETE_REMOVED_SQL: {
        const [keep] = params as [string[]];
        for (const origin of [...hosts.keys()]) if (!keep.includes(origin)) hosts.delete(origin);
        return [];
      }
      case sql.STORE_MONTH_SQL: {
        const [month, start, end, min] = params as [string, string, string, number];
        const inMonth = lookups.filter(([day]) => day >= start && day < end);
        if (!months.has(month)) {
          const total = inMonth.reduce((n, [, , l]) => n + l, 0);
          const unlisted = new Set(inMonth.filter(([day, host]) => !listedDays.has(`${day} ${host}`)).map(([, host]) => host));
          months.set(month, { lookups: total, shown: unlisted.size >= min });
        }
        for (const key of [...listedDays]) {
          const day = key.slice(0, 10);
          if (day >= start && day < end) listedDays.delete(key);
        }
        return [];
      }
      case sql.LISTED_SQL:
        return [...hosts.values()]
          .filter((h) => h.listed_day !== null && !h.withdrawn)
          .map((h) => ({
            origin: h.origin,
            listed_day: h.listed_day,
            checked_day: h.checked_day,
            good_day: h.good_day,
            latest_result: h.latest_result,
            display_name: h.display_name,
            records_list: h.records_list,
            filter_policy: h.filter_policy,
            governance: h.governance,
          }));
      case sql.HOST_COUNTS_SQL: {
        // As Postgres answers it: one row per (host, listed) group. Where the statement
        // does not de-duplicate the pairs it is given, each repeat of a pair joins the
        // same lookup rows again, and the group's sums grow by that many times.
        const [names, listed, from] = params as [string[], string[], string];
        const distinct = /SELECT DISTINCT/.test(text);
        const groups = new Map<string, { host: string; listed: string; times: number }>();
        names.forEach((host, i) => {
          const key = `${host} ${listed[i]}`;
          const g = groups.get(key) ?? { host, listed: listed[i], times: 0 };
          g.times = distinct ? 1 : g.times + 1;
          groups.set(key, g);
        });
        return [...groups.values()].map(({ host, listed: day0, times }) => {
          const rows = lookups.filter(([day, h]) => h === host && day >= day0);
          const since = rows.reduce((n, [, , l]) => n + l, 0) * times;
          const start = day0 > from ? day0 : from;
          const last30 = rows.filter(([day]) => day >= start).reduce((n, [, , l]) => n + l, 0) * times;
          return { host, listed_day: day0, last_30: String(last30), since_listed: String(since) };
        });
      }
      case sql.STORED_MONTHS_SQL:
        return [...months.keys()].sort().map((month) => ({ month, lookups: String(months.get(month)!.lookups), shown: months.get(month)!.shown }));
      case sql.FIRST_DAY_SQL: {
        const days = lookups.map(([day]) => day).sort();
        return [{ first_day: days[0] ?? null }];
      }
      default:
        assert.fail(`a statement the index does not send: ${text.slice(0, 60)}`);
    }
  }
  return { query, hosts, listedDays, months, lookups, log };
}
