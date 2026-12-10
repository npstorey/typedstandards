// typedstandards#188, Sprint TS-INDEX, the notice phase's second pull request: `/usage`
// says why its lookups and the dashboard's visitors differ (`usage-counts-differ`, N7 = A),
// with `{asking-day}`: the first whole UTC day on which production serves the asking box,
// read from the served page after the deploy (ruled: shape 1, the day set by its own
// commit; the code's stand-in is null, never the words file's sample).
//
// AN10: it renders inside the dashboard section, after `usage-dashboard` and before
// `usage-analytics-link`, where the count is on, analytics is on and the dashboard's
// address is set; in no other state; it names Plausible and not its address.
// AN11: it fails while ASKING_DAY is null, and while it equals the words file's sample day.
//
// The module's export is read through a specifier the type checker does not resolve.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createElement, type FunctionComponent } from 'react';
import { markup } from './tsx-render.test-support.ts';
import { WORDS } from './usage-words.test-support.ts';

const USAGE_COMPONENT = '@/components/UsageStatement';
const mod = (await import(USAGE_COMPONENT)) as { UsageStatement: FunctionComponent<Record<string, unknown>>; ASKING_DAY?: unknown };

/** The words file's sample, a stand-in and not a planned day. */
const SAMPLE_DAY = '2026-12-10';
/**
 * Set to true only if ORCH records that the day read from production is the sample's
 * (the contract's "For ORCH" item 5); the day's commit then cites that record here.
 */
const SAMPLE_DAY_RECORDED_AS_READ = false;

const DASHBOARD = 'https://plausible.io/example.org';
const ANALYTICS_ON = { service: 'plausible', id: 'pa-testkeyabcdef0123456' };
const ANALYTICS_DASHBOARD = { ...ANALYTICS_ON, dashboardUrl: DASHBOARD };
const USAGE = { state: 'months', rows: [{ month: '2026-12', lookups: 2953 }], firstDay: null };

function longDay(day: string): string {
  return new Date(`${day}T00:00:00Z`).toLocaleDateString('en-US', { year: 'numeric', month: 'long', day: 'numeric', timeZone: 'UTC' });
}
function text(html: string): string {
  return html.replace(/<[^>]+>/g, '').replace(/&#x27;/g, "'").replace(/&quot;/g, '"').replace(/&amp;/g, '&').replace(/\s+/g, ' ').trim();
}
function render(analytics: unknown, usage: unknown): string {
  return markup(createElement(mod.UsageStatement, { analytics, usage }));
}

test('AN11: ASKING_DAY is a UTC day read from production, not the stand-in', () => {
  assert.equal(typeof mod.ASKING_DAY, 'string', 'ASKING_DAY is set (it is null until the day is read from production)');
  assert.match(String(mod.ASKING_DAY), /^\d{4}-\d{2}-\d{2}$/);
  if (!SAMPLE_DAY_RECORDED_AS_READ) assert.notEqual(mod.ASKING_DAY, SAMPLE_DAY, "the words file's sample is a stand-in");
});

test('AN10: usage-counts-differ renders after usage-dashboard and before usage-analytics-link, as ruled', () => {
  const html = render(ANALYTICS_DASHBOARD, USAGE);
  const at = html.indexOf('data-statement="usage-counts-differ"');
  assert.ok(at !== -1, 'served where the count is on, analytics is on and the dashboard is set');
  const section = html.slice(html.indexOf('<section id="dashboard"'), html.indexOf('</section>', html.indexOf('<section id="dashboard"')));
  assert.ok(section.includes('data-statement="usage-counts-differ"'), 'inside the dashboard section');
  assert.ok(html.indexOf('data-statement="usage-dashboard"') < at && at < html.indexOf('data-statement="usage-analytics-link"'));
  const el = html.slice(html.lastIndexOf('<p', at), html.indexOf('</p>', at) + 4);
  const want = WORDS['usage-counts-differ'].text.replace('{asking-day}', longDay(String(mod.ASKING_DAY)));
  assert.equal(text(el), want);
  assert.doesNotMatch(el, /<a /, 'no link');
  // U3: it names Plausible and not its address.
  assert.match(el, /Plausible/);
  assert.doesNotMatch(el, /plausible\.io/i);
});

test('AN10: in no other state', () => {
  for (const [label, analytics, usage] of [
    ['count off, dashboard set', ANALYTICS_DASHBOARD, null],
    ['count on, analytics on without the dashboard', ANALYTICS_ON, USAGE],
    ['count on, analytics off', null, USAGE],
    ['count off, analytics off', null, null],
  ] as const) {
    assert.doesNotMatch(render(analytics, usage), /usage-counts-differ/, label);
  }
});
