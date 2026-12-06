// Test support, not a test: the 27 statements phase U of TS-INDEX serves
// (typedstandards#188, W0-01 to W0-07 and W0-23, as ruled), copied from the ruled
// words file entry by entry: each id's text, the conditions it is shown under,
// and its links. A name in braces is a variable, filled where the statement is
// served. `usage.test.ts` checks every served word against this map, by id.

export interface Conditions {
  count: 'on' | 'off' | 'any';
  analytics: 'on' | 'off' | 'any';
  dashboard: 'set' | 'unset' | 'any';
  state?: string;
}
export interface Link {
  text: string;
  href: string;
  external?: boolean;
}
export interface Word {
  text: string;
  conditions: Conditions;
  links?: Link[];
}

export const WORDS: Record<string, Word> = {
  'usage-meta-title': {
    text: 'Usage',
    conditions: { count: 'any', analytics: 'any', dashboard: 'any' },
  },
  'usage-meta-description': {
    text: 'Lookups counted by typedstandards.org across all websites, by finished month.',
    conditions: { count: 'on', analytics: 'any', dashboard: 'any' },
  },
  'usage-eyebrow': {
    text: 'Usage',
    conditions: { count: 'any', analytics: 'any', dashboard: 'any' },
  },
  'usage-heading-lookups': {
    text: 'Lookups by month',
    conditions: { count: 'any', analytics: 'any', dashboard: 'any' },
  },
  'usage-intro': {
    text: "How many times a link to a record was opened on this site's verifier, across all websites, by finished month.",
    conditions: { count: 'on', analytics: 'any', dashboard: 'any' },
  },
  'usage-col-month': {
    text: 'Month',
    conditions: { count: 'on', analytics: 'any', dashboard: 'any' },
  },
  'usage-col-lookups': {
    text: 'Lookups, all websites',
    conditions: { count: 'on', analytics: 'any', dashboard: 'any' },
  },
  'usage-cell-withheld': {
    text: 'not shown',
    conditions: { count: 'on', analytics: 'any', dashboard: 'any', state: 'a finished month under the rule of three' },
  },
  'usage-months-rule': {
    text: "A month's total appears after the month ends. Months and days are counted in Coordinated Universal Time (UTC).",
    conditions: { count: 'on', analytics: 'any', dashboard: 'any' },
  },
  'usage-first-day': {
    text: 'The first day counted is {first-day}, so the total for {first-month} covers only part of that month.',
    conditions: {
      count: 'on',
      analytics: 'any',
      dashboard: 'any',
      state: 'the first counted day is not the first day of its month, and that month has ended',
    },
  },
  'usage-none-yet': {
    text: 'No month has ended since this site began counting.',
    conditions: { count: 'on', analytics: 'any', dashboard: 'any', state: 'no finished month has a counted lookup' },
  },
  'usage-withheld-listed': {
    text: "A month's total is published only if at least three websites were looked up on days when they were not on the Publishers page. The rule makes it harder to work out, from the totals and the listed counts, how often one or two unlisted websites were looked up.",
    conditions: { count: 'on', analytics: 'any', dashboard: 'any' },
    links: [{ text: 'the Publishers page', href: '/publishers' }],
  },
  'usage-count-off': {
    text: 'This copy of the site does not count lookups, so it has no totals to show.',
    conditions: { count: 'off', analytics: 'any', dashboard: 'any' },
  },
  'usage-unavailable': {
    text: 'The totals could not be read just now. Try again later.',
    conditions: {
      count: 'on',
      analytics: 'any',
      dashboard: 'any',
      state: 'the read of the totals failed and no earlier copy of the page is served',
    },
  },
  'usage-lookup-heading': {
    text: 'What is counted',
    conditions: { count: 'on', analytics: 'any', dashboard: 'any' },
  },
  'usage-lookup-defined': {
    text: 'A lookup is one opening of a link to a record, whether or not it verifies.',
    conditions: { count: 'on', analytics: 'any', dashboard: 'any' },
  },
  'usage-by-lookup': {
    text: 'The count is by lookup, not by person: opening the same link twice counts twice. It keeps the website of the record and the day, and nothing about who opened the link.',
    conditions: { count: 'on', analytics: 'any', dashboard: 'any' },
  },
  'usage-not-counted': {
    text: 'Not counted: what you type or paste into the verifier; a saved bundle you drop in; links to records at addresses that are not public website names, such as an IP address or localhost; automatic requests from crawlers, link previews and browsers loading pages in advance.',
    conditions: { count: 'on', analytics: 'any', dashboard: 'any' },
  },
  'usage-floor': {
    text: 'These totals cover this verifier only. Records are also verified offline and by other verifiers, and none of that is counted here. Each total is a floor, not a measure of use.',
    conditions: { count: 'on', analytics: 'any', dashboard: 'any' },
  },
  'usage-privacy-link': {
    text: 'The privacy page says what the count keeps, and how to verify without being counted.',
    conditions: { count: 'on', analytics: 'any', dashboard: 'any' },
    links: [{ text: 'The privacy page', href: '/privacy#lookups' }],
  },
  'usage-dashboard-heading': {
    text: "Plausible's public dashboard",
    conditions: { count: 'any', analytics: 'on', dashboard: 'set' },
  },
  'usage-dashboard': {
    text: "Plausible's counts for this site are public: anyone can see them at {dashboard-label}. They are Plausible's counts of visitors to this site's pages, not counts of lookups, and this page shows none of them.",
    conditions: { count: 'any', analytics: 'on', dashboard: 'set' },
    links: [{ text: '{dashboard-label}', href: '{dashboard-url}', external: true }],
  },
  'usage-analytics-link': {
    text: "The privacy page describes this site's analytics.",
    conditions: { count: 'any', analytics: 'on', dashboard: 'set' },
    links: [{ text: 'The privacy page', href: '/privacy#analytics' }],
  },
  'usage-counts-differ': {
    text: "The dashboard's visitors and this page's lookups are counted differently, so the numbers differ. Each opening of a link to a record is one lookup, so one visitor can add several. Plausible counts only visitors whose browser ran Plausible's script, and since {asking-day} only those who allowed analytics. A lookup total adds the lookups of every day counted in its month; the dashboard can show a single day.",
    conditions: { count: 'on', analytics: 'on', dashboard: 'set' },
  },
  'lookups-listed': {
    text: "This site counts the website of each record you verify from a link you open, and the day. The count keeps no network address, no cookie, no identifier, and never the record. This site publishes totals across all websites, for finished months, on the Usage page. It publishes a website's own count only while that website is listed on the Publishers page, from the day it was listed. It publishes no other website's count. To verify without being counted, drop in a saved bundle, or verify offline with the command-line tool. When any verifier fetches a record, that record's own server sees the fetch. Only verifying a saved bundle offline avoids that.",
    conditions: { count: 'on', analytics: 'any', dashboard: 'any' },
    links: [
      { text: 'the Usage page', href: '/usage' },
      { text: 'the Publishers page', href: '/publishers' },
      { text: 'command-line tool', href: '{cli-url}', external: true },
    ],
  },
  'lookup-defined': {
    text: 'A lookup is one opening of a link to a record, whether or not it verifies.',
    conditions: { count: 'on', analytics: 'any', dashboard: 'any' },
  },
  'footer-usage-link': {
    text: 'Usage',
    conditions: { count: 'on', analytics: 'any', dashboard: 'any' },
    links: [{ text: 'Usage', href: '/usage' }],
  },
  'privacy-last-changed': {
    text: 'This page last changed on {date}.',
    conditions: { count: 'on', analytics: 'any', dashboard: 'any' },
  },
};

/**
 * `usage-not-counted` is served as a lead-in and a list (the words file's
 * `conventions.servedAs`): its text is the lead-in, a space, the items joined
 * with "; ", and a full stop.
 */
export function joinLeadIn(leadIn: string, items: string[]): string {
  return `${leadIn} ${items.join('; ')}.`;
}
