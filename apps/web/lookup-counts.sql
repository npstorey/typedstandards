-- The verifier's lookup count (typedstandards#143; IMPL TS-143): one row per UTC
-- day and host, with the number of link lookups of a record on that host. Nothing
-- else is kept: no network address, no cookie, no identifier, no path, never the
-- record. src/lib/lookup-count.ts is the one writer (INCREMENT_SQL) and holds two
-- readers across all hosts: TOTALS_SQL, the totals, and MONTHS_SQL
-- (typedstandards#188), the totals by UTC month with a count of websites. Neither
-- returns a host. The publisher index (typedstandards#188, phase T2) reads it too:
-- the per-host reader (HOST_COUNTS_SQL, src/lib/publisher-index.ts) returns the
-- count of each host it is given, the listed hosts only, from each one's listed
-- day; FIRST_DAY_SQL there reads the first counted day; and the daily check's
-- STORE_MONTH_SQL (src/lib/publisher-check.ts) keeps each finished month's total.
--
-- Run once, in the Neon project's SQL Editor, before LOOKUP_COUNT_DATABASE_URL is
-- set on the deployment.
CREATE TABLE IF NOT EXISTS lookup_counts (
  day date NOT NULL,
  host text NOT NULL,
  lookups integer NOT NULL CHECK (lookups > 0),
  PRIMARY KEY (day, host)
);

-- The reversal, after LOOKUP_COUNT_DATABASE_URL is removed:
--   DROP TABLE IF EXISTS lookup_counts;
