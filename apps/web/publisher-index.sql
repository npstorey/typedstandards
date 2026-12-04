-- The publisher index (typedstandards#188, phase T2 of TS-INDEX): what the daily
-- check keeps, in the lookup count's database. src/lib/publisher-check.ts is the one
-- writer of all three tables; src/lib/publisher-index.ts holds their readers.
--
--   publisher_hosts        one row per origin in the declared-hosts file: the day it
--                          was listed, the days of its latest and last good checks,
--                          the latest check's result, whether it has withdrawn with
--                          the nodeIds of the declarations it withdrew, and, from
--                          the last good check, the display name and the three
--                          addresses the page links. A row whose origin leaves the
--                          file is deleted at the next check.
--   publisher_listed_days  the days in a month on which each publisher was listed,
--                          by hostname; removed once that month's total is kept.
--   usage_months           each finished month's total across all websites, and
--                          whether it is published; kept once, after the month ends.
--
-- Nothing here records anything about any one reader.
--
-- Run once, in the Neon project's SQL Editor, before the deployment that serves the
-- daily check's route.
CREATE TABLE IF NOT EXISTS publisher_hosts (
  origin text PRIMARY KEY,
  listed_day date,
  latest_check_day date NOT NULL,
  last_good_day date,
  latest_result text NOT NULL CHECK (latest_result IN ('passed', 'not-fetched', 'failed')),
  withdrawn boolean NOT NULL DEFAULT false,
  withdrawn_node_ids text[] NOT NULL DEFAULT '{}',
  display_name text,
  records_list text,
  filter_policy text,
  governance text
);

CREATE TABLE IF NOT EXISTS publisher_listed_days (
  day date NOT NULL,
  host text NOT NULL,
  PRIMARY KEY (day, host)
);

CREATE TABLE IF NOT EXISTS usage_months (
  month text PRIMARY KEY CHECK (month ~ '^[0-9]{4}-[0-9]{2}$'),
  lookups bigint NOT NULL CHECK (lookups >= 0),
  shown boolean NOT NULL
);

-- The reversal, after the deployment that serves the daily check's route is gone:
--   DROP TABLE IF EXISTS usage_months, publisher_listed_days, publisher_hosts;
