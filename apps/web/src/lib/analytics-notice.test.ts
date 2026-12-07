// typedstandards#85 and #143, IMPL TS-143 Part 1: the analytics notice on
// typedstandards.org, under the owner's NA-2 B (tell, with a one-click off, for
// a service that sets no cookie), ND-2 A (fixed at the lower left on its
// conditions), ND-X-2 A (a hide control at every state), ND-M-2 B (six months,
// in the browser's own storage) and ND-H-2 A (per host). Rulings: hub #335
// 7226362407 and 7226545429; this issue's 7227111427 (the seat, on the
// premises report 7226900499).
//
// WHAT IS DRIVEN.
//   - The words, by the row each one is (planning `temp/s4/w0/words.md`
//     79f8556b…, `memo2/words2.md` 0e9f5a37…), and the drafted words W1-W9
//     of the premises report, which the words check reads.
//   - The browser script the layout renders before the page is interactive
//     (`ANALYTICS_CHOICE_SCRIPT`): it keeps the hide and the off, decides the
//     notice's place, and is the one implementation the notice, the privacy
//     page's control, the tag's loader and its send gate all call. It is run
//     in a `vm` context with a storage and a document of plain objects, so
//     what is tested is the bytes the browser runs.
//   - `AnalyticsNotice`, `AnalyticsChoice` and `PrivacyStatement`, rendered to
//     static markup.
//
// WHY THE IMPORTS ARE DYNAMIC. The modules this file drives did not exist on
// the base. Each test loads them through a specifier the type checker does not
// resolve, so the red commit failed test by test (a static import of a missing
// module fails the whole file at link time) and every commit type-checks.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import { createElement, type FunctionComponent } from 'react';
import { markup, source } from './tsx-render.test-support.ts';
import { resolveAnalytics } from './analytics.ts';

// --- Loading the modules under test -------------------------------------------

interface NoticeModule {
  ANALYTICS_MEMORY_KEY: string;
  MEMORY_MONTHS: number;
  ANALYTICS_API: string;
  NOTICE_PLACE_RULE: string;
  ANALYTICS_CHOICE_SCRIPT: string;
  holderOf(config: { service: string }): string;
  noticeWords(holder: string): {
    heading: string;
    telling: string[];
    turnOff: string;
    hide: string;
    privacyLink: string;
    off: string[];
  };
  choiceWords(holder: string): { on: string; off: string; turnOff: string; turnOn: string };
}

const NOTICE_MODULE = './analytics-notice.ts';
const NOTICE_COMPONENT = '@/components/AnalyticsNotice';
const CHOICE_COMPONENT = '@/components/AnalyticsChoice';

async function notice(): Promise<NoticeModule> {
  return (await import(NOTICE_MODULE)) as NoticeModule;
}

type Component = FunctionComponent<Record<string, unknown>>;

async function component(specifier: string, name: string): Promise<Component> {
  const mod = (await import(specifier)) as Record<string, Component>;
  assert.equal(typeof mod[name], 'function', `${specifier} exports ${name}`);
  return mod[name];
}

const { PrivacyStatement } = await import('@/components/PrivacyStatement');

const PLAUSIBLE = resolveAnalytics({ NEXT_PUBLIC_ANALYTICS_SERVICE: 'plausible', NEXT_PUBLIC_ANALYTICS_ID: 'pa-testkeyabcdef0123456' });

// --- The words, by row -----------------------------------------------------------

test('the notice says what the ruled rows say, for Plausible', async () => {
  const { noticeWords, holderOf } = await notice();
  assert.equal(holderOf({ service: 'plausible' }), 'Plausible');
  // The asking box's words, by the id of each ruled entry (typedstandards#188: N1 to N5 and K1-W, all A).
  assert.deepEqual(noticeWords('Plausible'), {
    'notice-heading': 'Site analytics',
    'notice-question': 'May your browser send the address of each page you visit on this site to Plausible, an analytics service that counts visits?',
    'notice-verify-line-asked': "If you allow analytics, a verify page's address is sent without what you verify.",
    'notice-way-back': 'You can change your answer on the privacy page.',
    'notice-allow': 'Allow analytics',
    'notice-dont-allow': "Don't allow analytics",
    'notice-hide': 'Hide this message',
    'notice-hide-means': 'If you hide this message or do not answer, nothing is sent to Plausible.',
    'notice-privacy-link': 'Full privacy page',
    'notice-allowed': 'You chose “Allow analytics”. Your browser will send the address of each page you visit on this site to Plausible.',
    'notice-verify-line-allowed': "A verify page's address is sent without what you verify.",
    'notice-not-allowed': "You chose “Don't allow analytics”. Nothing is sent to Plausible.",
    'notice-way-back-after': 'You can change this on the privacy page.',
  });
});

test("the privacy page's control says what N4 and N5 say", async () => {
  const { choiceWords } = await notice();
  assert.deepEqual(choiceWords('Plausible'), {
    'privacy-choice-unanswered': 'You have not answered, so nothing is sent to Plausible.',
    'privacy-choice-allowed': 'Analytics is allowed in this browser.',
    'privacy-choice-not-allowed': 'Analytics is not allowed in this browser. Nothing is sent to Plausible.',
    'privacy-choice-allow': 'Allow analytics',
    'privacy-choice-dont-allow': "Don't allow analytics",
  });
});

// --- The notice's markup -----------------------------------------------------------

test('the notice: its heading names it, and it asks, with Allow, Don\'t allow, the hide and the link', async () => {
  const AnalyticsNotice = await component(NOTICE_COMPONENT, 'AnalyticsNotice');
  const html = markup(createElement(AnalyticsNotice, { holder: 'Plausible' }));
  assert.match(html, /^<aside id="analytics-notice" class="analytics-notice" aria-labelledby="analytics-notice-heading">/);
  assert.match(html, /<h2 id="analytics-notice-heading"[^>]*>Site analytics<\/h2>/);
  assert.match(html, /class="[^"]*analytics-if-none">May your browser send the address of each page you visit on this site to Plausible, an analytics service that counts visits\?/);
  assert.match(html, /class="[^"]*analytics-if-none">If you allow analytics, a verify page&#x27;s address is sent without what you verify\./);
  assert.match(html, /class="[^"]*analytics-if-allow">You chose “Allow analytics”\. Your browser will send the address of each page you visit on this site to Plausible\./);
  assert.match(html, /class="[^"]*analytics-if-deny">You chose “Don&#x27;t allow analytics”\. Nothing is sent to Plausible\./);
  assert.match(html, /class="[^"]*analytics-if-answered">You can change this on the privacy page\./);
  // Three buttons, in one style: Allow and Don't allow before an answer, the hide in every state.
  const buttons = [...html.matchAll(/<button type="button" data-statement="[^"]*" class="([^"]*)"[^>]*>([^<]*)<\/button>/g)];
  assert.deepEqual(buttons.map((b) => b[2]), ['Allow analytics', 'Don&#x27;t allow analytics', 'Hide this message']);
  const style = (cls: string) => cls.split(' ').filter((c) => !c.startsWith('analytics-')).join(' ');
  assert.equal(style(buttons[0][1]), style(buttons[2][1]), 'the same style');
  assert.equal(style(buttons[1][1]), style(buttons[2][1]), 'the same style');
  assert.match(buttons[0][1], /analytics-if-none/, 'Allow shows only before an answer');
  assert.match(buttons[1][1], /analytics-if-none/, "and Don't allow");
  assert.doesNotMatch(buttons[2][1], /analytics-/, 'the hide shows in every state');
  // In every state, the link opens the page at its analytics section (C4 = A).
  const links = [...html.matchAll(/<a href="([^"]*)" data-statement="notice-privacy-link" class="([^"]*)"[^>]*>Full privacy page<\/a>/g)];
  assert.deepEqual(links.map((l) => l[1]), ['/privacy#analytics']);
  assert.doesNotMatch(links[0][2], /analytics-/, 'shown in every state');
  assert.doesNotMatch(html, /cookie/i);
});

// --- The browser script: memory, state and place -----------------------------------

const MONTH = 30 * 24 * 3600 * 1000;
const T0 = Date.UTC(2026, 10, 27, 12, 0, 0); // 2026-11-27T12:00:00Z
const SIX_MONTHS_AFTER_T0 = Date.UTC(2027, 4, 27, 12, 0, 0);

class MemoryStorage {
  data = new Map<string, string>();
  getItem(key: string) {
    return this.data.has(key) ? (this.data.get(key) as string) : null;
  }
  setItem(key: string, value: string) {
    this.data.set(key, String(value));
  }
  removeItem(key: string) {
    this.data.delete(key);
  }
}

class BlockedStorage {
  getItem(): string | null {
    throw new Error('SecurityError');
  }
  setItem(): void {
    throw new Error('SecurityError');
  }
  removeItem(): void {
    throw new Error('SecurityError');
  }
}

interface Rect {
  left: number;
  right: number;
  top: number;
  bottom: number;
  width: number;
  height: number;
}

function rect(left: number, top: number, width: number, height: number): Rect {
  return { left, top, width, height, right: left + width, bottom: top + height };
}

interface Page {
  clock: { now: number };
  storage: MemoryStorage | BlockedStorage | undefined;
  attrs: Map<string, string>;
  styles: Map<string, string>;
  cookieTouched: boolean;
  api(): {
    read(): { usable: boolean; hidden: boolean; off: boolean };
    hide(): boolean;
    off(): boolean;
    on(): boolean;
    place(): void;
  };
  loads: number;
  /** Each time the script asked the tag to stop the page in view: whether the off was kept by then. */
  stops: boolean[];
}

/** A page: a document of plain objects, a storage, a clock; the script run in it. */
async function page(opts: {
  storage?: MemoryStorage | BlockedStorage;
  now?: number;
  notice?: Rect;
  controls?: Rect[];
  scrollY?: number;
  /** The tag's stop (IMPL TS-143b): recorded (the default), failing, or not on the page. */
  stop?: 'records' | 'throws' | 'absent';
}): Promise<Page> {
  const { ANALYTICS_CHOICE_SCRIPT, ANALYTICS_API } = await notice();
  const clock = { now: opts.now ?? T0 };
  const attrs = new Map<string, string>();
  const styles = new Map<string, string>();
  const state = { cookieTouched: false, loads: 0, stops: [] as boolean[] };
  class ClockDate extends Date {
    constructor(...args: unknown[]) {
      if (args.length === 0) super(clock.now);
      else super(...(args as [string]));
    }
    static now() {
      return clock.now;
    }
  }
  const noticeElement = opts.notice
    ? {
        getBoundingClientRect: () => opts.notice as Rect,
        contains: (el: unknown) => el === noticeElement,
      }
    : null;
  const controls = (opts.controls ?? []).map((r) => ({ getBoundingClientRect: () => r }));
  const document = {
    documentElement: {
      setAttribute: (k: string, v: string) => attrs.set(k, String(v)),
      getAttribute: (k: string) => attrs.get(k) ?? null,
      style: { setProperty: (k: string, v: string) => styles.set(k, String(v)) },
    },
    getElementById: (id: string) => (id === 'analytics-notice' ? noticeElement : null),
    querySelectorAll: () => (noticeElement ? [noticeElement, ...controls] : controls),
    get cookie(): string {
      state.cookieTouched = true;
      return '';
    },
    set cookie(_v: string) {
      state.cookieTouched = true;
    },
  };
  const sandbox: Record<string, unknown> = {
    document,
    Date: ClockDate,
    JSON,
    Math,
    isNaN,
    scrollY: opts.scrollY ?? 0,
    __typedstandardsAnalyticsLoad: () => {
      state.loads++;
    },
  };
  if ((opts.stop ?? 'records') !== 'absent') {
    sandbox.__typedstandardsAnalyticsStop = () => {
      state.stops.push((sandbox[ANALYTICS_API] as { read(): { off: boolean } }).read().off);
      if (opts.stop === 'throws') throw new Error('vendor failure');
    };
  }
  sandbox.window = sandbox;
  if (opts.storage) sandbox.localStorage = opts.storage;
  vm.runInContext(ANALYTICS_CHOICE_SCRIPT, vm.createContext(sandbox));
  return {
    clock,
    storage: opts.storage,
    attrs,
    styles,
    get cookieTouched() {
      return state.cookieTouched;
    },
    get loads() {
      return state.loads;
    },
    get stops() {
      return [...state.stops];
    },
    // `read()` returns an object of the script's realm; it is copied into this one so
    // that `deepEqual`, which compares prototypes, reads only its values.
    api: () => {
      const api = sandbox[ANALYTICS_API] as ReturnType<Page['api']>;
      return { ...api, read: () => ({ ...api.read() }) };
    },
  };
}

test('the memory: the key, the period, and nothing in a cookie', async () => {
  const { ANALYTICS_MEMORY_KEY, MEMORY_MONTHS, ANALYTICS_API, ANALYTICS_CHOICE_SCRIPT } = await notice();
  assert.equal(ANALYTICS_MEMORY_KEY, 'typedstandards-analytics');
  assert.equal(MEMORY_MONTHS, 6);
  assert.equal(ANALYTICS_API, '__typedstandardsAnalytics');
  assert.doesNotMatch(ANALYTICS_CHOICE_SCRIPT, /cookie/i);
  assert.ok(!ANALYTICS_CHOICE_SCRIPT.includes('</'), 'nothing in it can close the script element');
  const storage = new MemoryStorage();
  const p = await page({ storage });
  assert.equal(p.api().hide(), true);
  assert.equal(p.api().off(), true);
  assert.deepEqual([...storage.data.keys()], ['typedstandards-analytics'], 'one key, the probe removed');
  assert.deepEqual(JSON.parse(storage.data.get('typedstandards-analytics') as string), {
    form: 'asks',
    hidden: '2026-11-27T12:00:00.000Z',
    deny: '2026-11-27T12:00:00.000Z',
  });
  assert.equal(p.cookieTouched, false);
});

test('the hide is kept six months, then forgotten', async () => {
  const storage = new MemoryStorage();
  const p = await page({ storage });
  assert.deepEqual(p.api().read(), { usable: true, hidden: false, off: true });
  p.api().hide();
  assert.equal(p.attrs.get('data-analytics-notice'), 'none', 'hidden at once');
  p.clock.now = SIX_MONTHS_AFTER_T0 - 1;
  assert.equal(p.api().read().hidden, true, 'a moment before six months');
  p.clock.now = SIX_MONTHS_AFTER_T0;
  assert.equal(p.api().read().hidden, false, 'at six months');
  assert.equal(storage.data.has('typedstandards-analytics'), false, 'and the expired entry is removed');
});

test('the off is kept six months, then forgotten, and the hide keeps its own date', async () => {
  const storage = new MemoryStorage();
  const p = await page({ storage });
  p.api().off();
  assert.equal(p.attrs.get('data-analytics-state'), 'off');
  p.clock.now = T0 + 3 * MONTH;
  p.api().hide();
  p.clock.now = SIX_MONTHS_AFTER_T0;
  assert.deepEqual(p.api().read(), { usable: true, hidden: true, off: true });
  assert.deepEqual(Object.keys(JSON.parse(storage.data.get('typedstandards-analytics') as string)), ['form', 'hidden']);
});

test('per host: what one host keeps, another does not read', async () => {
  const here = new MemoryStorage();
  const elsewhere = new MemoryStorage();
  (await page({ storage: here })).api().on();
  assert.equal((await page({ storage: elsewhere })).api().read().off, true);
  assert.equal((await page({ storage: here })).api().read().off, false);
});

test('the off can be undone, and turning it on loads the tag at once', async () => {
  const storage = new MemoryStorage();
  const p = await page({ storage });
  p.api().off();
  assert.equal(p.api().on(), true);
  assert.equal(p.api().read().off, false);
  assert.equal(p.attrs.get('data-analytics-state'), 'on');
  assert.equal(p.loads, 1);
  assert.deepEqual(JSON.parse(storage.data.get('typedstandards-analytics') as string), { form: 'asks', allow: '2026-11-27T12:00:00.000Z' }, 'the Allow is kept, in place of the answer before it');
});

// The owner's B (the seat's ruling 7245138073): where the browser refuses this site's
// storage, analytics does not load and nothing is sent, so the notice, whose first
// sentence would then be false, is not shown.
test('a browser that keeps nothing: the notice is not shown, nothing is claimed, and no off is kept', async () => {
  for (const storage of [new BlockedStorage(), undefined]) {
    const p = await page({ storage, notice: rect(24, 560, 360, 216) });
    assert.deepEqual(p.api().read(), { usable: false, hidden: false, off: false });
    assert.equal(p.attrs.get('data-analytics-storage'), 'none');
    assert.equal(p.attrs.get('data-analytics-notice'), 'none', 'not shown');
    assert.equal(p.attrs.get('data-analytics-place'), undefined, 'and never placed');
    assert.equal(p.api().off(), false, 'the off cannot be kept, so it does not happen');
    assert.equal(p.attrs.get('data-analytics-state'), 'on');
    assert.equal(p.api().hide(), false);
    assert.equal(p.attrs.get('data-analytics-notice'), 'none');
  }
});

// IMPL TS-143b, finding 2 (the seat's ruling 7258719073, "the off should stop the page in
// view as well"; premises 7264185848, read 7264226452): the vendor's script keeps sending
// the page's engagement after the off, past the gate. So the off, once kept, asks the
// tag's loader to stop the page in view (`analytics.test.ts` drives that stop). It asks
// after the off is kept, so the one pageview the stop asks the vendor for is dropped by
// the gate.
test('the off stops the page in view: once the off is kept, it asks the tag to stop, once', async () => {
  const p = await page({ storage: new MemoryStorage() });
  assert.equal(p.api().hide(), true);
  assert.deepEqual(p.stops, [], 'the hide does not stop analytics');
  assert.equal(p.api().off(), true);
  assert.deepEqual(p.stops, [true], 'asked once, with the off already kept');
  assert.equal(p.api().on(), true);
  assert.deepEqual(p.stops, [true], 'the on does not ask');
});

test('where storage is refused the off is not kept, so the tag is not asked to stop', async () => {
  const p = await page({ storage: new BlockedStorage() });
  assert.equal(p.api().off(), false);
  assert.deepEqual(p.stops, []);
});

test("the off is kept and reported whether the tag's stop fails or is not on the page", async () => {
  for (const stop of ['throws', 'absent'] as const) {
    const p = await page({ storage: new MemoryStorage(), stop });
    assert.equal(p.api().off(), true, stop);
    assert.equal(p.api().read().off, true, stop);
    assert.equal(p.attrs.get('data-analytics-state'), 'off', stop);
  }
});

test('stored values that are not ours are read as nothing', async () => {
  for (const value of ['not json', '[]', '{"off":"not a date"}', '{"off":12}', 'null']) {
    const storage = new MemoryStorage();
    storage.setItem('typedstandards-analytics', value);
    const p = await page({ storage });
    assert.deepEqual(p.api().read(), { usable: true, hidden: false, off: true }, value);
  }
});

// --- The place (ND-2 A's first condition, as the seat ruled it: 7227111427 reading 1) --

test('the rule: fixed unless a control is under its box; touching is not under', async () => {
  const { NOTICE_PLACE_RULE } = await notice();
  const rule = vm.runInNewContext(`(${NOTICE_PLACE_RULE})`, { Math }) as (box: Rect, controls: Rect[]) => string;
  // The notice as measured at 1,280 by 800 on main a59453c1: 360 by 216 px, 24 px from the left and the foot.
  const box = rect(24, 560, 360, 216);
  assert.equal(rule(box, []), 'fixed');
  assert.equal(rule(box, [rect(400, 560, 100, 40)]), 'fixed', 'beside it');
  assert.equal(rule(box, [rect(24, 520, 360, 40)]), 'fixed', 'its foot touching the top');
  assert.equal(rule(box, [rect(384, 600, 100, 40)]), 'fixed', 'its left touching the right');
  // /verify at 1,280: the verifier's input, 38 px of it under the notice and 87 px wide.
  assert.equal(rule(box, [rect(297, 548, 704, 50)]), 'flow');
  assert.equal(rule(box, [rect(383, 775, 10, 10)]), 'flow', 'one pixel over a corner');
});

test('the place, as the page decides it before first paint', async () => {
  const box = rect(24, 560, 360, 216);
  const clear = await page({ storage: new MemoryStorage(), notice: box, controls: [rect(400, 100, 100, 40)] });
  assert.equal(clear.attrs.get('data-analytics-notice'), 'show');
  assert.equal(clear.attrs.get('data-analytics-place'), 'fixed');
  assert.equal(clear.styles.get('--analytics-notice-h'), '216px');

  const covered = await page({ storage: new MemoryStorage(), notice: box, controls: [rect(297, 548, 704, 50)] });
  assert.equal(covered.attrs.get('data-analytics-place'), 'flow');
  assert.equal(covered.attrs.get('data-analytics-notice'), 'show');

  // The rule reads the first screen at the top of the page, whatever the scroll when the
  // script runs: a control 548 px down the page is under the box even when the page
  // opened scrolled 400 px, where it shows at 148 px.
  const below = await page({ storage: new MemoryStorage(), notice: box, controls: [rect(297, 548 - 400, 704, 50)], scrollY: 400 });
  assert.equal(below.attrs.get('data-analytics-place'), 'flow');

  const hidden = new MemoryStorage();
  (await page({ storage: hidden })).api().hide();
  const again = await page({ storage: hidden, notice: box });
  assert.equal(again.attrs.get('data-analytics-notice'), 'none');

  const off = new MemoryStorage();
  (await page({ storage: off })).api().off();
  const later = await page({ storage: off, notice: box });
  assert.equal(later.attrs.get('data-analytics-notice'), 'none', 'the off is an answer: the notice does not return');
  assert.equal(later.attrs.get('data-analytics-state'), 'off');
});

// --- The focus rule and the foot margin (ND-2 A's second condition) --------------------

test('while the notice is fixed, the page keeps a foot margin and a scroll padding as tall as it', () => {
  const css = source('app/globals.css');
  const fixed = 'html[data-analytics-notice="show"][data-analytics-place="fixed"]';
  assert.ok(css.includes(`${fixed} {`), 'the rule on the root');
  const rule = css.slice(css.indexOf(`${fixed} {`), css.indexOf('}', css.indexOf(`${fixed} {`)));
  assert.match(rule, /scroll-padding-bottom: calc\(var\(--analytics-notice-h\) \+ 2 \* var\(--analytics-notice-gap\)\);/);
  const body = css.slice(css.indexOf(`${fixed} body {`), css.indexOf('}', css.indexOf(`${fixed} body {`)));
  assert.match(body, /padding-bottom: calc\(var\(--analytics-notice-h\) \+ 2 \* var\(--analytics-notice-gap\)\);/);
  assert.match(css, /\.analytics-notice \{\s*display: none;/, 'nothing shows before the script decides');
});

// --- Wiring ---------------------------------------------------------------------------

test('the layout renders the notice and its script only when the tag renders, the script before the tag', () => {
  const layout = source('app/layout.tsx');
  assert.match(layout, /\{SITE_ANALYTICS && \(\s*<AnalyticsNotice holder=\{holderOf\(SITE_ANALYTICS\)\} \/>\s*\)\}/);
  assert.match(layout, /<main className="flex-1">\s*\{SITE_ANALYTICS && \(/, 'at the top of <main>');
  const script = layout.indexOf('ANALYTICS_CHOICE_SCRIPT }}');
  assert.ok(script > layout.indexOf('</footer>'), 'after the page, so it can see every control');
  assert.ok(script < layout.indexOf('<AnalyticsTags'), 'before the tag, whose loader and gate call it');
  assert.match(layout, /<html lang="en" suppressHydrationWarning>/, 'the script sets attributes on <html> before hydration');
});

// --- The privacy page -------------------------------------------------------------------

test('/privacy with the tag: the storage statement says what is kept, where, and for how long (W6)', () => {
  const html = markup(createElement(PrivacyStatement, { analytics: PLAUSIBLE }));
  const at = html.indexOf('data-statement="storage"');
  const statement = html.slice(at, html.indexOf('</p>', at));
  assert.match(
    statement,
    /This site sets no cookies\. It remembers whether you hid its message, and your\s+answer about analytics if you gave one\. It keeps both in your browser&#x27;s\s+storage for this site, under the name <code class="font-mono">typedstandards-analytics<\/code>, and uses them for\s+six months\./,
  );
  assert.doesNotMatch(statement, /stores nothing in your browser/);
  assert.match(html, /data-statement="storage" class="analytics-with-storage"/);
  // Where the browser keeps nothing (and without JavaScript), today's statement, which is true there.
  const plain = html.indexOf('data-statement="storage-no-storage"');
  assert.equal(
    html.slice(plain, html.indexOf('</p>', plain)),
    'data-statement="storage-no-storage" class="analytics-without-storage">This site sets no cookies, and its code stores nothing in your browser.',
  );
});

test('/privacy without the tag: the storage statement is unchanged', () => {
  const html = markup(createElement(PrivacyStatement, { analytics: null }));
  const at = html.indexOf('data-statement="storage"');
  assert.equal(
    html.slice(at, html.indexOf('</p>', at)),
    'data-statement="storage">This site sets no cookies, and its code stores nothing in your browser.',
  );
  assert.doesNotMatch(html, /analytics-choice/);
});

test('/privacy with the tag: the way back, after the way to object (N4, N5)', async () => {
  const html = markup(createElement(PrivacyStatement, { analytics: PLAUSIBLE }));
  // N4, two whole forms: the one naming the control shows only where the browser keeps
  // the answer (and so shows the control); the other, as built, elsewhere.
  const objection = html.slice(html.indexOf('data-statement="analytics-objection"'));
  assert.match(
    objection,
    /^data-statement="analytics-objection" class="analytics-with-storage">To object, do not allow analytics\. If you allowed it, you can change your\s+answer below\. You can also use an ad blocker or other content blocker that\s+blocks/,
  );
  // Without JavaScript the sentence C6 ruled shows (7496138899); a browser that refuses
  // storage has a form of its own (below).
  const plain = html.slice(html.indexOf('data-statement="analytics-objection-no-storage"'));
  assert.match(
    plain,
    /^data-statement="analytics-objection-no-storage" class="analytics-without-script">Without JavaScript, this site cannot ask, so Plausible&#x27;s script does not\s+load and nothing is sent to <code class="font-mono">plausible\.io<\/code>\./,
  );
  const css = source('app/globals.css');
  assert.match(css, /\.analytics-with-storage,\s*html\[data-analytics-storage="kept"\] \.analytics-without-storage \{\s*display: none;/);
  assert.match(css, /html\[data-analytics-storage="kept"\] \.analytics-with-storage \{\s*display: block;/);
  const choice = html.indexOf('data-statement="analytics-choice"');
  assert.ok(choice > html.indexOf('data-statement="analytics-objection-no-storage"'), 'after the way to object');
  const block = html.slice(choice, html.indexOf('</section>', choice));
  assert.match(block, /class="analytics-if-none"[^>]*>You have not answered, so nothing is sent to Plausible\./);
  assert.match(block, /class="analytics-if-allow"[^>]*>Analytics is allowed in this browser\./);
  assert.match(block, /class="analytics-if-deny"[^>]*>Analytics is not allowed in this browser\. Nothing is sent to Plausible\./);
  const buttons = [...block.matchAll(/<button type="button" data-statement="[^"]*" class="([^"]*)"[^>]*>([^<]*)<\/button>/g)];
  assert.deepEqual(buttons.map((b) => b[2]), ['Allow analytics', 'Don&#x27;t allow analytics']);
  assert.match(buttons[0][1], /analytics-unless-allow/);
  assert.match(buttons[1][1], /analytics-unless-deny/);

  const AnalyticsChoice = await component(CHOICE_COMPONENT, 'AnalyticsChoice');
  assert.ok(markup(createElement(AnalyticsChoice, { holder: 'Plausible' })).includes('Allow analytics'));
});

// The owner's B (the seat's ruling 7245138073, after the seat's read 7228204844). Three
// states, each with sentences true in it:
//   - storage kept (the script set data-analytics-storage="kept"): as built;
//   - storage refused ("none"): analytics does not load and nothing is sent, and the page
//     says so; the way to object names no flag kept in that same storage (finding 2);
//   - no JavaScript (no attribute): nothing loads, and the page is as built.
test('/privacy in a browser that refuses storage: analytics does not load here, and the page says why (B)', () => {
  const html = markup(createElement(PrivacyStatement, { analytics: PLAUSIBLE }));
  const paragraph = (id: string) => {
    const at = html.indexOf(`data-statement="${id}"`);
    assert.ok(at !== -1, id);
    return html.slice(at, html.indexOf('</p>', at));
  };
  assert.equal(
    paragraph('analytics-refused'),
    'data-statement="analytics-refused" class="analytics-storage-refused">' +
      'This site counts visits with Plausible Analytics only where your browser can keep your answer about analytics. ' +
      "This browser does not keep this site&#x27;s storage, so this site does not ask, analytics does not load here, and nothing is sent to Plausible.",
  );
  assert.equal(
    paragraph('analytics-objection-refused'),
    'data-statement="analytics-objection-refused" class="analytics-storage-refused">' +
      'In a browser that keeps this site&#x27;s storage, this site asks before analytics loads, and you can change the answer on this page. ' +
      'You can also block <code class="font-mono">plausible.io</code> with an ad blocker or other content blocker.',
  );
  assert.doesNotMatch(paragraph('analytics-objection-refused'), /excluding-localstorage/, 'finding 2: no flag kept in the refused storage');
  // What would be untrue or irrelevant in that browser is not shown there; the dashboard line is true anywhere.
  for (const id of ['analytics-what', 'analytics-redaction', 'analytics-vendor']) {
    assert.match(paragraph(id), new RegExp(`^data-statement="${id}" class="analytics-unless-refused">`), id);
  }
  assert.ok(html.indexOf('data-statement="analytics-refused"') < html.indexOf('data-statement="analytics-what"'), 'first in the section');
  assert.ok(html.indexOf('data-statement="analytics-objection-refused"') < html.indexOf('data-statement="analytics-choice"'));
  // The storage statement there is today's, which is true where nothing is kept.
  assert.match(paragraph('storage-no-storage'), /class="analytics-without-storage">This site sets no cookies, and its code stores nothing in your browser\.$/);

  const css = source('app/globals.css');
  assert.match(css, /\.analytics-storage-refused \{\s*display: none;/);
  assert.match(css, /html\[data-analytics-storage="none"\] \.analytics-storage-refused \{\s*display: block;/);
  assert.match(css, /html\[data-analytics-storage="none"\] \.analytics-unless-refused,\s*html\[data-analytics-storage\] \.analytics-without-script \{\s*display: none;/);
});
