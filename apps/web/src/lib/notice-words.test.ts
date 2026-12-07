// typedstandards#188, Sprint TS-INDEX, the notice phase, criteria AN5, AN7 and AN9
// (static): every word the analytics box and `/privacy`'s analytics section and storage
// statement serve is a ruled word, matched by id (`notice-words.test-support.ts`, copied
// from the ruled words file). Each entry's element carries its served id; its text is the
// ruled text with `{service}` and `{key}` filled; its links are as ruled; its class is
// the one its `state` names in the stylesheet; each surface shows its words in the ruled
// order in each state. The four statements the notice phase leaves as served are pinned by
// the sha256 of their markup at the base, 8cdf19f1, and the retired words appear nowhere.
// The browser reads of the same states are the phase's evidence, not these tests.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { createElement, type FunctionComponent } from 'react';
import { markup, source } from './tsx-render.test-support.ts';
import { NOTICE_WORDS, type NoticeWord } from './notice-words.test-support.ts';

type Component = FunctionComponent<Record<string, unknown>>;
const NOTICE_COMPONENT = '@/components/AnalyticsNotice';
const CHOICE_COMPONENT = '@/components/AnalyticsChoice';
async function component(specifier: string, name: string): Promise<Component> {
  const mod = (await import(specifier)) as Record<string, Component>;
  assert.equal(typeof mod[name], 'function', `${specifier} exports ${name}`);
  return mod[name];
}
const { PrivacyStatement } = (await import('@/components/PrivacyStatement')) as unknown as { PrivacyStatement: Component };

const HOLDER = 'Plausible';
const VARS: Record<string, string> = { service: HOLDER, key: 'typedstandards-analytics' };
const ANALYTICS_ON = { service: 'plausible', id: 'pa-testkeyabcdef0123456' };
const ANALYTICS_DASHBOARD = { ...ANALYTICS_ON, dashboardUrl: 'https://plausible.io/example.org' };
const PRIVACY_CONFIGS: [string, Record<string, unknown>][] = [
  ['analytics on, count on', { analytics: ANALYTICS_ON, lookupCount: { totals: null } }],
  ['analytics on, count off', { analytics: ANALYTICS_ON, lookupCount: null }],
  ['dashboard set, count on', { analytics: ANALYTICS_DASHBOARD, lookupCount: { totals: null } }],
  ['dashboard set, count off', { analytics: ANALYTICS_DASHBOARD, lookupCount: null }],
];

// --- Reading served markup (as usage.test.ts reads it) ------------------------------------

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
/** The ids in document order, with the `analytics-` classes of each element. */
function sequence(html: string): { id: string; classes: string[] }[] {
  return [...html.matchAll(/<[a-z0-9]+ [^>]*data-statement="([^"]+)"[^>]*>/g)].map((m) => ({
    id: m[1],
    classes: (/ class="([^"]*)"/.exec(m[0])?.[1] ?? '').split(' ').filter((c) => c.startsWith('analytics-')),
  }));
}
function classesOf(el: string): string[] {
  const open = /^<[^>]+>/.exec(el)![0];
  return (/ class="([^"]*)"/.exec(open)?.[1] ?? '').split(' ').filter((c) => c.startsWith('analytics-'));
}
function anchors(el: string): { text: string; href: string; external?: true }[] {
  return [...el.matchAll(/<a href="([^"]+)"([^>]*)>([\s\S]*?)<\/a>/g)].map((m) =>
    / target="_blank" rel="noopener noreferrer"/.test(m[2]) ? { text: text(m[3]), href: m[1], external: true } : { text: text(m[3]), href: m[1] },
  );
}
function fill(s: string): string {
  return s.replace(/\{([a-z-]+)\}/g, (_, name: string) => {
    assert.ok(name in VARS, `variable ${name}`);
    return VARS[name];
  });
}

// --- Each ruled state, as the stylesheet names it ------------------------------------------

const STATE_CLASS: Record<string, string | null> = {
  'every state of the box': null,
  'before an answer': 'analytics-if-none',
  'before an answer, after the question': 'analytics-if-none',
  'before an answer, before the buttons': 'analytics-if-none',
  'before an answer, beside the hide': 'analytics-if-none',
  'after Allow, on the page where the answer was given, until the hide or the next page': 'analytics-if-allow',
  'after Allow, after the line that says so': 'analytics-if-allow',
  "after Don't allow, on the page where the answer was given, until the hide or the next page": 'analytics-if-deny',
  'after an answer': 'analytics-if-answered',
  "the browser refuses this site's storage": 'analytics-storage-refused',
  "unless the browser refuses this site's storage; shown without JavaScript too": 'analytics-unless-refused',
  "unless the browser refuses this site's storage": 'analytics-unless-refused',
  'the choice script has not run on the page: without JavaScript, or where it fails to load or run': 'analytics-without-script',
  "the browser keeps this site's storage": 'analytics-with-storage',
  "the browser keeps this site's storage; no answer is kept": 'analytics-if-none',
  "the browser keeps this site's storage; Allow is kept": 'analytics-if-allow',
  "the browser keeps this site's storage; Don't allow is kept": 'analytics-if-deny',
  "the browser keeps this site's storage; no answer is kept, or Don't allow is kept": 'analytics-unless-allow',
  "the browser keeps this site's storage; no answer is kept, or Allow is kept (option B: only while Allow is kept)": 'analytics-unless-deny',
};
/** The rule in `globals.css` that shows each class only in its state. */
const CSS_RULE: Record<string, string> = {
  'analytics-if-none': 'html:not([data-analytics-answer="none"]) .analytics-if-none',
  'analytics-if-allow': 'html:not([data-analytics-answer="allow"]) .analytics-if-allow',
  'analytics-if-deny': 'html:not([data-analytics-answer="deny"]) .analytics-if-deny',
  'analytics-if-answered': 'html:not([data-analytics-answer="allow"]):not([data-analytics-answer="deny"]) .analytics-if-answered',
  'analytics-unless-allow': 'html[data-analytics-answer="allow"] .analytics-unless-allow',
  'analytics-unless-deny': 'html[data-analytics-answer="deny"] .analytics-unless-deny',
  'analytics-storage-refused': 'html[data-analytics-storage="none"] .analytics-storage-refused',
  'analytics-unless-refused': 'html[data-analytics-storage="none"] .analytics-unless-refused',
  'analytics-with-storage': 'html[data-analytics-storage="kept"] .analytics-with-storage',
};
/** Whether an element with these classes shows for an answer. */
function shows(classes: string[], answer: 'none' | 'allow' | 'deny'): boolean {
  return classes.every((c) => {
    if (c === 'analytics-if-none') return answer === 'none';
    if (c === 'analytics-if-allow') return answer === 'allow';
    if (c === 'analytics-if-deny') return answer === 'deny';
    if (c === 'analytics-if-answered') return answer !== 'none';
    if (c === 'analytics-unless-allow') return answer !== 'allow';
    if (c === 'analytics-unless-deny') return answer !== 'deny';
    return true;
  });
}

const BOX_IDS = Object.keys(NOTICE_WORDS).filter((id) => id.startsWith('notice-'));
const CHOICE_IDS = Object.keys(NOTICE_WORDS).filter((id) => id.startsWith('privacy-choice-'));
const SECTION_IDS = Object.keys(NOTICE_WORDS).filter((id) => id.startsWith('privacy-') && !id.startsWith('privacy-choice-'));

/** Each element of an entry: its served id, its ruled text, its links, its class. */
function assertServedAsRuled(html: string, id: string, word: NoticeWord): void {
  const found = elements(html, word.servedAs);
  assert.ok(found.length > 0, `${id} is served as ${word.servedAs}`);
  const want = STATE_CLASS[word.conditions.state ?? ''];
  assert.ok(want !== undefined, `${id}: a class for "${word.conditions.state}"`);
  const seenLinks: string[] = [];
  for (const el of found) {
    assert.equal(text(el), fill(word.text), id);
    const links = anchors(el);
    if (id === 'notice-privacy-link') {
      // The element is the link: one, to /privacy#analytics, in every state of the box (C4 = A).
      assert.equal(links.length, 1, 'the element is the link');
      const href = links[0].href;
      assert.ok((word.links ?? []).some((l) => l.href === href && l.text === links[0].text), `${id}: ${href}`);
      seenLinks.push(href);
      assert.deepEqual(classesOf(el), want === null ? [] : [want], `${id} ${href}: its class`);
    } else {
      assert.deepEqual(links, (word.links ?? []).map(({ text: t, href, external }) => (external ? { text: t, href, external } : { text: t, href })), `${id}: links`);
      assert.deepEqual(classesOf(el), want === null ? [] : [want], `${id}: its class`);
    }
  }
  if (id === 'notice-privacy-link') assert.deepEqual(seenLinks, (word.links ?? []).map((l) => l.href));
}

// --- AN5: the box -------------------------------------------------------------------------

test('AN5: the box serves its 13 ids, each as ruled, and no other word', async () => {
  const AnalyticsNotice = await component(NOTICE_COMPONENT, 'AnalyticsNotice');
  const html = markup(createElement(AnalyticsNotice, { holder: HOLDER }));
  assert.deepEqual(ids(html), [...BOX_IDS].sort());
  for (const id of BOX_IDS) assertServedAsRuled(html, id, NOTICE_WORDS[id]);
  let rest = html;
  for (const id of BOX_IDS) for (const el of elements(html, id)) rest = rest.replace(el, '');
  assert.equal(text(rest), '', 'no word outside a ruled element');
});

test("AN5, AN8 and AN9: the box's order in each state, and the link's target", async () => {
  const AnalyticsNotice = await component(NOTICE_COMPONENT, 'AnalyticsNotice');
  const html = markup(createElement(AnalyticsNotice, { holder: HOLDER }));
  const visible = (answer: 'none' | 'allow' | 'deny') => sequence(html).filter((s) => shows(s.classes, answer)).map((s) => s.id);
  assert.deepEqual(visible('none'), [
    'notice-heading',
    'notice-question',
    'notice-verify-line-asked',
    'notice-way-back',
    'notice-allow',
    'notice-dont-allow',
    'notice-hide',
    'notice-hide-means',
    'notice-privacy-link',
  ]);
  assert.deepEqual(visible('allow'), ['notice-heading', 'notice-allowed', 'notice-verify-line-allowed', 'notice-way-back-after', 'notice-hide', 'notice-privacy-link']);
  assert.deepEqual(visible('deny'), ['notice-heading', 'notice-not-allowed', 'notice-way-back-after', 'notice-hide', 'notice-privacy-link']);
  const link = (answer: 'none' | 'allow' | 'deny') =>
    elements(html, 'notice-privacy-link')
      .filter((el) => shows(classesOf(el), answer))
      .map((el) => /^<a href="([^"]+)"/.exec(el)![1]);
  // C4 = A: to the analytics section in every state.
  assert.deepEqual(link('none'), ['/privacy#analytics']);
  assert.deepEqual(link('allow'), ['/privacy#analytics']);
  assert.deepEqual(link('deny'), ['/privacy#analytics']);
});

// --- AN5 and AN7: /privacy's section, the control and the storage statement --------------------

test("AN5: /privacy's analytics section and storage statement serve their ids, each as ruled, in every analytics state", async () => {
  for (const [label, props] of PRIVACY_CONFIGS) {
    const html = markup(createElement(PrivacyStatement, props));
    for (const id of [...SECTION_IDS, ...CHOICE_IDS]) assertServedAsRuled(html, id, NOTICE_WORDS[id]);
    const served = ids(html);
    for (const id of CHOICE_IDS) assert.ok(served.includes(id), `${label}: ${id}`);
    // The section keeps its order (N4's drawing A).
    const order = ['analytics-refused', 'analytics-what', 'analytics-redaction', 'analytics-vendor', 'analytics-objection', 'analytics-objection-refused', 'analytics-objection-no-storage', 'analytics-choice'];
    const at = order.map((id) => html.indexOf(`data-statement="${id}"`));
    assert.deepEqual([...at].sort((a, b) => a - b), at, `${label}: order`);
    assert.ok(at.every((i) => i > html.indexOf('<section id="analytics"')), label);
  }
});

test('AN7: the control holds its three lines, then Allow and Don\'t allow, each with the class for its states, and nothing else', async () => {
  const AnalyticsChoice = await component(CHOICE_COMPONENT, 'AnalyticsChoice');
  const html = markup(createElement(AnalyticsChoice, { holder: HOLDER }));
  assert.match(html, /^<div data-statement="analytics-choice" class="analytics-choice /);
  assert.deepEqual(
    sequence(html).map((s) => s.id),
    ['analytics-choice', 'privacy-choice-unanswered', 'privacy-choice-allowed', 'privacy-choice-not-allowed', 'privacy-choice-allow', 'privacy-choice-dont-allow'],
  );
  const visible = (answer: 'none' | 'allow' | 'deny') =>
    sequence(html)
      .filter((s) => s.id !== 'analytics-choice' && shows(s.classes, answer))
      .map((s) => s.id);
  assert.deepEqual(visible('none'), ['privacy-choice-unanswered', 'privacy-choice-allow', 'privacy-choice-dont-allow']);
  assert.deepEqual(visible('allow'), ['privacy-choice-allowed', 'privacy-choice-dont-allow']);
  assert.deepEqual(visible('deny'), ['privacy-choice-not-allowed', 'privacy-choice-allow']);
  let rest = html;
  for (const id of CHOICE_IDS) for (const el of elements(html, id)) rest = rest.replace(el, '');
  assert.equal(text(rest), '', 'no word outside a ruled element');
  // A press moves focus to the button the new state shows (AnalyticsChoice.tsx).
  const tsx = source('components/AnalyticsChoice.tsx');
  assert.match(tsx, /if \(api\(\)\?\.on\(\)\) dontAllow\.current\?\.focus\(\);/);
  assert.match(tsx, /if \(api\(\)\?\.off\(\)\) allow\.current\?\.focus\(\);/);
  // The box's answers move focus to "Hide this message" (AnalyticsNotice.tsx).
  const box = source('components/AnalyticsNotice.tsx');
  assert.match(box, /if \(api\(\)\?\.on\(\)\) hideButton\.current\?\.focus\(\);/);
  assert.match(box, /if \(api\(\)\?\.off\(\)\) hideButton\.current\?\.focus\(\);/);
});

test('AN5: each state class has its rule in the stylesheet, and the control shows only where storage is kept', () => {
  const css = source('app/globals.css');
  for (const [cls, rule] of Object.entries(CSS_RULE)) assert.ok(css.includes(rule), `${cls}: ${rule}`);
  assert.match(css, /\.analytics-choice \{\s*display: none;/);
  assert.match(css, /html\[data-analytics-storage="kept"\] \.analytics-choice \{\s*display: block;/);
});

// --- AN5: what does not move, and what retires ------------------------------------------------

// sha256 of each statement's markup, rendered from PrivacyStatement at the base (8cdf19f1),
// the same in each analytics state; the dashboard line only where the dashboard is set.
// (`analytics-redaction` and `analytics-objection-no-storage` serve ruled words from C8 and C6.)
const UNCHANGED: Record<string, string> = {
  'analytics-dashboard': '4e70498249587a362668d6b22dc495fbc98e6221fd41478907090e230efd0c5b',
  'analytics-vendor': '93f995483f3697e99bac18f8e460c494ccd2b374bea5203975504c7521803203',
  'storage-no-storage': 'f29d63f8db5832684bd478bdd1422cbcc90799f5b587429a9a69d30acea58e6f',
  'other-sites': 'bb28a174b17fe07401216f96920ab11db949d1b604ecb135af3001419f2656a6',
};

test('AN5: the four statements the phase leaves are byte-identical to the base, in every analytics state', () => {
  for (const [label, props] of PRIVACY_CONFIGS) {
    const html = markup(createElement(PrivacyStatement, props));
    for (const [id, sha] of Object.entries(UNCHANGED)) {
      if (id === 'analytics-dashboard' && !label.startsWith('dashboard')) {
        assert.deepEqual(elements(html, id), [], `${label}: ${id}`);
        continue;
      }
      assert.equal(createHash('sha256').update(elements(html, id).join('\n')).digest('hex'), sha, `${label}: ${id}`);
    }
  }
});

/** The words the notice phase retires (the contract's §2), as a reader reads them. */
const RETIRED = [
  'Your browser sends the address of each page you visit on this site to',
  'Turn analytics off',
  'Turn analytics on',
  'Analytics is on in this browser.',
  'Analytics is off in this browser.',
  'from the next page you open',
  'can keep a choice to turn analytics off',
  'This site counts visits with Plausible Analytics. Your browser loads',
  'To object, turn analytics off below.',
  'this page shows a button that turns analytics off',
  'and that you turned analytics off if you did',
  // The words check's card (7496138899): C3, C5, C6, C7 and C8 replace these.
  'If you hide this message, nothing',
  'You chose Allow analytics.',
  "You chose Don't allow analytics.",
  'To object, use an ad blocker',
  'It remembers that you hid its message',
  "Depending on this site's settings with Plausible",
  "A click on a link from a verify page is sent without the link's address.",
];

test('AN5: the retired words appear in no render of the box, the control or /privacy', async () => {
  const AnalyticsNotice = await component(NOTICE_COMPONENT, 'AnalyticsNotice');
  const AnalyticsChoice = await component(CHOICE_COMPONENT, 'AnalyticsChoice');
  const renders = [
    markup(createElement(AnalyticsNotice, { holder: HOLDER })),
    markup(createElement(AnalyticsChoice, { holder: HOLDER })),
    ...PRIVACY_CONFIGS.map(([, props]) => markup(createElement(PrivacyStatement, props))),
  ];
  for (const html of renders) for (const words of RETIRED) assert.ok(!text(html).includes(words), words);
});
