// typedstandards#188, Sprint TS-INDEX, the notice phase: the analytics box asks (K1 = B,
// hub #335 7387848048). Nothing reaches Plausible before "Allow analytics"; "Don't allow
// analytics" keeps that answer and stops the page in view; each answer is kept six
// months from its own time; what the telling box kept reads as nothing kept, so each
// such reader is asked once (N6 = A).
//
// WHAT IS DRIVEN. The browser script the layout renders (`ANALYTICS_CHOICE_SCRIPT`), run
// in a `vm` page of plain objects, as `analytics-notice.test.ts` runs it, and, where a
// test says so, the tag beside it in the same page: the loader `AnalyticsTags` renders
// (`plausibleLoader`) and the initializer (`PLAUSIBLE_INIT`) with the vendor's start-up,
// so the gate is the `transformRequest` the vendor's `init` receives. What is tested is
// the bytes the browser runs.
//
// WHY THE IMPORT IS DYNAMIC. The script's `answer()` and the marker did not exist on the
// base. The module is loaded through a specifier the type checker does not resolve, so
// the red commit fails test by test, at its assertions, and type-checks.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import { PLAUSIBLE_INIT, plausibleLoader } from './analytics.ts';

interface Memory {
  usable: boolean;
  hidden: boolean;
  off: boolean;
}
interface Api {
  read(): Memory;
  answer?(): string;
  hide(): boolean;
  off(): boolean;
  on(): boolean;
  place(): void;
}
interface NoticeModule {
  ANALYTICS_CHOICE_SCRIPT: string;
  ANALYTICS_API: string;
  ANALYTICS_MEMORY_KEY: string;
}

const NOTICE_MODULE = './analytics-notice.ts';
async function notice(): Promise<NoticeModule> {
  return (await import(NOTICE_MODULE)) as NoticeModule;
}

const KEY = 'typedstandards-analytics';
const TEST_ID = 'pa-testkeyabcdef0123456';
const SCRIPT_SRC = `https://plausible.io/js/${TEST_ID}.js`;
const T0 = Date.UTC(2026, 10, 27, 12, 0, 0); // 2026-11-27T12:00:00Z
const AT_T0 = '2026-11-27T12:00:00.000Z';
const MONTH = 30 * 24 * 3600 * 1000;
const SIX_MONTHS_AFTER_T0 = Date.UTC(2027, 4, 27, 12, 0, 0);
const LIVE = '2026-11-20T09:30:00.000Z'; // a week before T0
const EXPIRED = '2026-03-01T09:30:00.000Z'; // more than six months before T0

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

/** A storage whose probe passes but whose read throws (a browser's storage can fail so). */
class ReadThrowsStorage extends MemoryStorage {
  override getItem(): string | null {
    throw new Error('read failure');
  }
}

/** The notice's box as measured at 1,280 by 800 (analytics-notice.test.ts:410-411). */
const BOX = { left: 24, top: 560, width: 360, height: 216, right: 384, bottom: 776 };

// tracker/src/plausible.js:58-65 at 0855e286, the web script's start-up (analytics.test.ts:117).
const VENDOR_STARTUP = 'window.plausible=(window.plausible||{});if(plausible.o){__init(plausible.o)}plausible.init=__init;';

type Payload = Record<string, unknown>;
const PAGEVIEW: Payload = { n: 'pageview', v: 1, u: 'https://typedstandards.org/badge', d: 'typedstandards.org', r: null };

interface Page {
  clock: { now: number };
  attrs: Map<string, string>;
  api(): Api;
  /** Scripts the tag's loader inserted (with `tag`). */
  inserted: { id: string; src: string }[];
  /** Calls of the tag's loader and stop, when the tag is stubbed: the stop records `read().off` at its call. */
  loads: number;
  stops: boolean[];
  /** The gate, with `tag`. */
  transform(payload: Payload): Payload | null;
  /** The page's own `storage` listeners, with `listen`. */
  dispatchStorage(key: string | null): void;
  /** Any other listener the page set, on `window` or `document`, with `listen`. */
  dispatch(target: 'window' | 'document', type: string, event?: Record<string, unknown>): void;
  /** The types the page listens for, with `listen`; `capture` marks a capture listener. */
  listening(): string[];
  /** With `timers`: the delays the page asked for, and a run of every timer due by the clock. */
  delays: number[];
  runTimers(): void;
  /** Code run in the page, as the page's own scripts run it. */
  run(source: string): unknown;
  /** With `history`: the calls that reached the page's own `pushState` and `replaceState`. */
  historyCalls: string[];
  /** With `tag`: how many calls wait in the vendor's queue (`plausible.q`). */
  queued(): number;
  cookieTouched: boolean;
}

/**
 * A page: a document of plain objects, a storage, a clock; the script run in it, and with
 * `tag` the tag after it, as the layout renders them. With `listen` the page has
 * `addEventListener`, as a browser has; without it, as `analytics-notice.test.ts`'s page.
 */
async function page(opts: {
  storage?: MemoryStorage;
  now?: number;
  notice?: boolean;
  tag?: boolean;
  listen?: boolean;
  /** `setTimeout` and `clearTimeout` on the page's clock, as a browser has them. */
  timers?: boolean;
  /** `history.pushState` and `history.replaceState`, as a browser has them. */
  history?: boolean;
}): Promise<Page> {
  const { ANALYTICS_CHOICE_SCRIPT, ANALYTICS_API } = await notice();
  const clock = { now: opts.now ?? T0 };
  const attrs = new Map<string, string>();
  const state = { loads: 0, stops: [] as boolean[], cookieTouched: false };
  const inserted: { id: string; src: string }[] = [];
  const listeners: ((e: { key: string | null }) => void)[] = [];
  const others: { target: 'window' | 'document'; type: string; capture: boolean; fn: (e: Record<string, unknown>) => void }[] = [];
  const timers: { id: number; due: number; fn: () => void }[] = [];
  const delays: number[] = [];
  let nextTimer = 1;
  const received: { transformRequest?: (p: Payload) => Payload | null }[] = [];
  class ClockDate extends Date {
    constructor(...args: unknown[]) {
      if (args.length === 0) super(clock.now);
      else super(...(args as [string]));
    }
    static now() {
      return clock.now;
    }
  }
  const noticeElement = opts.notice === false ? null : { getBoundingClientRect: () => BOX, contains: (el: unknown) => el === noticeElement };
  const document: Record<string, unknown> = {
    documentElement: {
      setAttribute: (k: string, v: string) => attrs.set(k, String(v)),
      getAttribute: (k: string) => attrs.get(k) ?? null,
      style: { setProperty: () => undefined },
    },
    getElementById: (id: string) => (id === 'analytics-notice' ? noticeElement : inserted.find((s) => s.id === id) ?? null),
    querySelectorAll: () => (noticeElement ? [noticeElement] : []),
    createElement: () => ({ id: '', async: false, src: '' }),
    head: { appendChild: (s: { id: string; src: string }) => inserted.push(s) },
    get cookie(): string {
      state.cookieTouched = true;
      return '';
    },
    set cookie(_v: string) {
      state.cookieTouched = true;
    },
  };
  const sandbox: Record<string, unknown> = { document, Date: ClockDate, JSON, Math, isNaN, URL, scrollY: 0, __init: (o: never) => received.push(o) };
  sandbox.window = sandbox;
  if (opts.storage) sandbox.localStorage = opts.storage;
  if (opts.listen) {
    sandbox.addEventListener = (type: string, fn: (e: { key: string | null }) => void, capture?: unknown) => {
      if (type === 'storage') listeners.push(fn);
      else others.push({ target: 'window', type, capture: capture === true, fn: fn as never });
    };
    document.addEventListener = (type: string, fn: (e: Record<string, unknown>) => void, capture?: unknown) => {
      others.push({ target: 'document', type, capture: capture === true, fn });
    };
  }
  const historyCalls: string[] = [];
  if (opts.history) {
    sandbox.history = {
      pushState: (_s: unknown, _t: unknown, url: unknown) => historyCalls.push(`push ${String(url)}`),
      replaceState: (_s: unknown, _t: unknown, url: unknown) => historyCalls.push(`replace ${String(url)}`),
    };
  }
  // The tag's stop asks the vendor's queue for a pageview only where the page has `fetch`.
  if (opts.tag) sandbox.fetch = () => Promise.resolve({ status: 202 });
  if (opts.timers) {
    sandbox.setTimeout = (fn: () => void, ms: number) => {
      delays.push(ms);
      const id = nextTimer++;
      timers.push({ id, due: clock.now + ms, fn });
      return id;
    };
    sandbox.clearTimeout = (id: number) => {
      const at = timers.findIndex((t) => t.id === id);
      if (at !== -1) timers.splice(at, 1);
    };
  }
  if (!opts.tag) {
    sandbox.__typedstandardsAnalyticsLoad = () => {
      state.loads++;
    };
    sandbox.__typedstandardsAnalyticsStop = () => {
      state.stops.push((sandbox[ANALYTICS_API] as Api).read().off);
    };
  }
  const context = vm.createContext(sandbox);
  vm.runInContext(ANALYTICS_CHOICE_SCRIPT, context);
  if (opts.tag) {
    for (const script of [PLAUSIBLE_INIT, plausibleLoader(TEST_ID), VENDOR_STARTUP]) vm.runInContext(script, context);
  }
  return {
    clock,
    attrs,
    inserted,
    get loads() {
      return state.loads;
    },
    get stops() {
      return [...state.stops];
    },
    get cookieTouched() {
      return state.cookieTouched;
    },
    // `read()` returns an object of the script's realm; it is copied into this one so
    // that `deepEqual`, which compares prototypes, reads only its values.
    api: () => {
      const api = sandbox[ANALYTICS_API] as Api;
      return { ...api, read: () => ({ ...api.read() }) };
    },
    transform: (payload) => {
      const t = received[0]?.transformRequest;
      assert.equal(typeof t, 'function', 'the vendor received transformRequest');
      return (t as (p: Payload) => Payload | null)(structuredClone(payload));
    },
    dispatchStorage: (key) => {
      for (const fn of listeners) fn({ key });
    },
    dispatch: (target, type, event = {}) => {
      for (const l of others.filter((o) => o.target === target && o.type === type)) l.fn(event);
    },
    listening: () => others.map((o) => `${o.target} ${o.type}${o.capture ? ' (capture)' : ''}`),
    delays,
    runTimers: () => {
      for (const t of timers.filter((x) => x.due <= clock.now)) {
        timers.splice(timers.indexOf(t), 1);
        t.fn();
      }
    },
    run: (source) => vm.runInContext(source, context),
    historyCalls,
    queued: () => ((sandbox.plausible as { q?: unknown[] } | undefined)?.q ?? []).length,
  };
}

function kept(storage: MemoryStorage): unknown {
  const raw = storage.getItem(KEY);
  return raw === null ? null : JSON.parse(raw);
}

function answerOf(p: Page): string {
  const api = p.api();
  assert.equal(typeof api.answer, 'function', 'the script reports the answer');
  return (api.answer as () => string)();
}

// --- AN1: nothing before Allow --------------------------------------------------------

test('AN1: before an answer the box asks, the loader inserts nothing, and the gate drops a pageview', async () => {
  const p = await page({ storage: new MemoryStorage(), tag: true });
  assert.deepEqual(p.api().read(), { usable: true, hidden: false, off: true });
  assert.equal(answerOf(p), 'none');
  assert.equal(p.attrs.get('data-analytics-notice'), 'show', 'the box shows');
  assert.equal(p.attrs.get('data-analytics-answer'), 'none');
  assert.equal(p.attrs.get('data-analytics-state'), 'off');
  assert.deepEqual(p.inserted, [], 'no request to plausible.io');
  assert.equal(p.transform(PAGEVIEW), null, 'the pageview is dropped');
});

// --- AN2: Allow and Don't allow, and what the box then says ------------------------------

test('AN2: Allow keeps the Allow, loads the tag at once, and the box stays on that page with its after-Allow body', async () => {
  const storage = new MemoryStorage();
  const p = await page({ storage, tag: true });
  assert.equal(p.api().on(), true);
  assert.deepEqual(p.api().read(), { usable: true, hidden: false, off: false });
  assert.equal(answerOf(p), 'allow');
  assert.deepEqual(p.inserted.map((s) => s.src), [SCRIPT_SRC], 'the script, once, at once');
  assert.notEqual(p.transform(PAGEVIEW), null, 'the next pageview goes to the redaction');
  assert.equal(p.attrs.get('data-analytics-answer'), 'allow');
  assert.equal(p.attrs.get('data-analytics-state'), 'on');
  assert.equal(p.attrs.get('data-analytics-notice'), 'show', 'the box stays, with its after-answer body');
  assert.deepEqual(kept(storage), { form: 'asks', allow: AT_T0 });
  assert.equal(p.cookieTouched, false);
});

test("AN2: Don't allow keeps the answer and stops the page in view once; nothing loads", async () => {
  const storage = new MemoryStorage();
  const p = await page({ storage });
  assert.equal(p.api().off(), true);
  assert.deepEqual(p.stops, [true], 'the stop, once, with the answer already kept');
  assert.equal(p.loads, 0);
  assert.deepEqual(p.api().read(), { usable: true, hidden: false, off: true });
  assert.equal(answerOf(p), 'deny');
  assert.equal(p.attrs.get('data-analytics-answer'), 'deny');
  assert.equal(p.attrs.get('data-analytics-notice'), 'show', 'the box stays, with its after-answer body');
  assert.deepEqual(kept(storage), { form: 'asks', deny: AT_T0 });
  const tagged = await page({ storage: new MemoryStorage(), tag: true });
  tagged.api().off();
  assert.deepEqual(tagged.inserted, []);
  assert.equal(tagged.transform(PAGEVIEW), null);
});

test("AN2: Allow, then Don't allow on the same page: the stop runs after the answer is kept", async () => {
  const storage = new MemoryStorage();
  const p = await page({ storage });
  assert.equal(p.api().on(), true);
  assert.equal(p.loads, 1);
  assert.deepEqual(p.stops, []);
  assert.equal(p.api().off(), true);
  assert.deepEqual(p.stops, [true], 'one stop, reading the Don\'t allow already kept');
  assert.equal(answerOf(p), 'deny');
  assert.deepEqual(kept(storage), { form: 'asks', deny: AT_T0 }, 'one answer is kept, never both');
});

test('AN2: each answer is kept six months from its own time; then it reads as no answer and the box asks again', async () => {
  for (const action of ['on', 'off'] as const) {
    const storage = new MemoryStorage();
    const p = await page({ storage });
    p.api()[action]();
    p.clock.now = T0 + 3 * MONTH;
    p.api().hide();
    p.clock.now = SIX_MONTHS_AFTER_T0 - 1;
    assert.equal(answerOf(p), action === 'on' ? 'allow' : 'deny', `${action}: a moment before six months`);
    p.clock.now = SIX_MONTHS_AFTER_T0;
    assert.equal(answerOf(p), 'none', `${action}: at six months`);
    assert.deepEqual(p.api().read(), { usable: true, hidden: true, off: true }, `${action}: the hide keeps its own date`);
    assert.deepEqual(Object.keys(kept(storage) as object), ['form', 'hidden'], `${action}: the expired answer is removed`);
    const hideExpires = Date.UTC(2027, 7, 27, 12, 0, 0); // six months after the hide
    const later = await page({ storage, now: hideExpires });
    assert.equal(later.attrs.get('data-analytics-notice'), 'show', `${action}: the box asks again`);
    assert.equal(kept(storage), null, `${action}: nothing is kept, not even the marker`);
  }
});

// --- AN3: what the telling box kept reads as nothing kept (N6 = A) ----------------------

// The telling box's values, in its `save()`'s format (analytics-notice.ts:130-131 at the base:
// `hidden`, then `off`, each an ISO time), live and expired; the base's values not its own
// (analytics-notice.test.ts:397); and values the asking box does not recognise.
const NOT_KEPT: string[] = [
  ...[LIVE, EXPIRED].flatMap((t) => [JSON.stringify({ hidden: t }), JSON.stringify({ off: t }), JSON.stringify({ hidden: t, off: t })]),
  'not json',
  '[]',
  '{"off":"not a date"}',
  '{"off":12}',
  'null',
  '{"form":"tells"}',
  '{"form":"asks"}',
  JSON.stringify({ form: 'asks', allow: LIVE, deny: LIVE }),
  JSON.stringify({ form: 'asks', allow: 12 }),
  JSON.stringify({ form: 'asks', deny: ['2026-11-20'] }),
  JSON.stringify([{ form: 'asks', allow: LIVE }]),
  '42',
];

test('AN3: each such value reads as no answer, the box asks, nothing loads, and the value is removed at that read', async () => {
  for (const value of NOT_KEPT) {
    const storage = new MemoryStorage();
    storage.setItem(KEY, value);
    const p = await page({ storage, tag: true });
    assert.deepEqual(p.api().read(), { usable: true, hidden: false, off: true }, value);
    assert.equal(answerOf(p), 'none', value);
    assert.equal(p.attrs.get('data-analytics-notice'), 'show', `${value}: the box asks`);
    assert.equal(p.attrs.get('data-analytics-answer'), 'none', `${value}: the control shows no answer`);
    assert.deepEqual(p.inserted, [], `${value}: nothing loads`);
    assert.equal(p.transform(PAGEVIEW), null, `${value}: nothing is sent`);
    assert.equal(kept(storage), null, `${value}: removed`);
  }
});

test('AN3: a storage whose read throws: read() does not throw, and reads as no answer', async () => {
  const storage = new ReadThrowsStorage();
  const p = await page({ storage, tag: true });
  assert.deepEqual(p.api().read(), { usable: true, hidden: false, off: true });
  assert.equal(answerOf(p), 'none');
  assert.deepEqual(p.inserted, []);
  assert.equal(p.transform(PAGEVIEW), null);
});

test('AN3: asked once: after a hide or an answer in the asking box, a fresh page does not show the box', async () => {
  for (const action of ['hide', 'on', 'off'] as const) {
    const storage = new MemoryStorage();
    storage.setItem(KEY, JSON.stringify({ hidden: LIVE, off: LIVE }));
    const first = await page({ storage });
    assert.equal(first.attrs.get('data-analytics-notice'), 'show', `${action}: the telling box's reader is asked`);
    first.api()[action]();
    const next = await page({ storage });
    assert.equal(next.attrs.get('data-analytics-notice'), 'none', `${action}: asked once`);
  }
});

test('AN3: the marker: every write carries it, and it is never kept alone', async () => {
  const storage = new MemoryStorage();
  const p = await page({ storage });
  p.api().hide();
  assert.deepEqual(kept(storage), { form: 'asks', hidden: AT_T0 });
  p.api().on();
  assert.deepEqual(kept(storage), { form: 'asks', hidden: AT_T0, allow: AT_T0 });
  p.api().off();
  assert.deepEqual(kept(storage), { form: 'asks', hidden: AT_T0, deny: AT_T0 });
  p.clock.now = SIX_MONTHS_AFTER_T0;
  p.api().read();
  assert.equal(kept(storage), null, 'when nothing else is kept, the key is removed');
});

// --- AN8: the box after an answer ----------------------------------------------------------

test('AN8: after an answer the box stays on that page until the hide; the next page does not show it', async () => {
  for (const action of ['on', 'off'] as const) {
    const storage = new MemoryStorage();
    const p = await page({ storage });
    p.api()[action]();
    assert.equal(p.attrs.get('data-analytics-notice'), 'show', `${action}: stays on that page`);
    // A navigation that opens a new page without a reload re-runs the place.
    p.api().place();
    assert.equal(p.attrs.get('data-analytics-notice'), 'none', `${action}: not on the next page`);
    const fresh = await page({ storage });
    assert.equal(fresh.attrs.get('data-analytics-notice'), 'none', `${action}: not on a fresh load`);
    const hidden = await page({ storage: new MemoryStorage() });
    hidden.api()[action]();
    hidden.api().hide();
    assert.equal(hidden.attrs.get('data-analytics-notice'), 'none', `${action}: the hide closes it`);
  }
});

// --- AN4: the script uses no construct the loader does not use -----------------------------

/** Constructs a browser that runs the loader might not run. */
const MODERN = /=>|\blet\b|\bconst\b|\bclass\b|`|\?\.|\?\?|\.\.\./;

test('AN4: the script uses no construct the loader does not use', async () => {
  const { ANALYTICS_CHOICE_SCRIPT } = await notice();
  assert.doesNotMatch(plausibleLoader(TEST_ID), MODERN, 'the loader itself');
  assert.doesNotMatch(PLAUSIBLE_INIT, MODERN, 'the initializer');
  assert.doesNotMatch(ANALYTICS_CHOICE_SCRIPT, MODERN);
  assert.ok(!ANALYTICS_CHOICE_SCRIPT.includes('</'));
  assert.doesNotMatch(ANALYTICS_CHOICE_SCRIPT, /cookie/i);
});

// --- AN12: another open tab --------------------------------------------------------------
//
// Measured in Chromium on build CA, on main and on a draft of the asking box: a tab that
// loaded the vendor's script after an Allow sent its engagement events at each hide after
// Don't allow in another tab, since those events pass outside the gate and the stop acts on
// the page in view only. The browser tells every other tab of the same site that its
// storage changed (the `storage` event); the page then reads the answer again, and a page
// that was allowed calls the loader's stop once the Allow is no longer kept.

test("AN12: Don't allow in another tab stops a page that was allowed, once", async () => {
  const storage = new MemoryStorage();
  const a = await page({ storage, listen: true });
  const b = await page({ storage, listen: true });
  assert.equal(a.api().on(), true);
  assert.equal(b.api().off(), true);
  a.dispatchStorage(KEY);
  assert.deepEqual(a.stops, [true], 'tab A is stopped, reading the Don\'t allow kept');
  assert.equal(a.attrs.get('data-analytics-state'), 'off');
  assert.equal(a.attrs.get('data-analytics-answer'), 'deny');
  a.dispatchStorage(KEY);
  assert.deepEqual(a.stops, [true], 'once: it was no longer allowed');
});

test('AN12: a storage change that leaves the Allow kept, or another key, or a page never allowed: no stop', async () => {
  const storage = new MemoryStorage();
  const a = await page({ storage, listen: true });
  const b = await page({ storage, listen: true });
  a.api().on();
  b.api().hide();
  a.dispatchStorage(KEY);
  a.dispatchStorage('another-key');
  assert.deepEqual(a.stops, [], 'still allowed');
  const c = await page({ storage: new MemoryStorage(), listen: true });
  c.dispatchStorage(KEY);
  assert.deepEqual(c.stops, [], 'never allowed');
  // Every key cleared at once (`key` null) is read as a change too.
  const shared = new MemoryStorage();
  const d = await page({ storage: shared, listen: true });
  d.api().on();
  shared.data.clear();
  d.dispatchStorage(null);
  assert.deepEqual(d.stops, [true]);
});

// --- AN17: an Allow that stops being live sends nothing more ------------------------------
//
// Once an Allow stops being live, nothing more is sent from any page, the page in view
// included: at its lapse, six months from its own time, and when this site's storage is
// cleared in the same tab while the page is open. The page then calls the tag's stop, once.

/** An Allow, as the asking box keeps it, that is live until `until`. */
function allowUntil(until: number): string {
  const d = new Date(until);
  d.setUTCMonth(d.getUTCMonth() - 6);
  return JSON.stringify({ form: 'asks', allow: d.toISOString() });
}
const TIMER_LIMIT = 2147483647; // the largest delay a browser's setTimeout keeps

test('AN17: an Allow that lapses on the page in view stops that page, once, at the lapse', async () => {
  const storage = new MemoryStorage();
  storage.setItem(KEY, allowUntil(T0 + 10_000));
  const p = await page({ storage, listen: true, timers: true });
  assert.equal(p.attrs.get('data-analytics-state'), 'on', 'allowed on load');
  assert.ok(p.delays.length > 0 && p.delays.at(-1)! <= TIMER_LIMIT, 'a timer to the lapse');
  p.clock.now = T0 + 5_000;
  p.runTimers();
  assert.deepEqual(p.stops, [], 'not before the lapse');
  p.clock.now = T0 + 10_001;
  p.runTimers();
  assert.deepEqual(p.stops, [true], 'stopped at the lapse, with the Allow no longer live');
  assert.equal(p.attrs.get('data-analytics-state'), 'off');
  p.clock.now = T0 + 20_000;
  p.runTimers();
  p.dispatch('document', 'visibilitychange');
  assert.deepEqual(p.stops, [true], 'once');
});

test("AN17: the lapse timer stays within the browser's limit, and is set again until the lapse", async () => {
  const p = await page({ storage: new MemoryStorage(), listen: true, timers: true });
  assert.equal(p.api().on(), true);
  assert.equal(p.delays.at(-1), TIMER_LIMIT, 'six months is past the limit, so the limit');
  p.clock.now = T0 + TIMER_LIMIT;
  p.runTimers();
  assert.deepEqual(p.stops, [], 'still allowed');
  assert.equal(p.delays.at(-1), TIMER_LIMIT, 'set again');
});

test('AN17: storage cleared in the same tab: the next hide, blur, unload, back or click stops the page, once', async () => {
  for (const [target, type, event] of [
    ['document', 'visibilitychange', {}],
    ['window', 'blur', {}],
    ['window', 'pagehide', {}],
    ['window', 'popstate', {}],
    ['window', 'click', {}],
  ] as const) {
    const storage = new MemoryStorage();
    const p = await page({ storage, listen: true, timers: true });
    p.api().on();
    storage.data.clear();
    p.dispatch(target, type, event);
    assert.deepEqual(p.stops, [true], `${target} ${type}`);
    p.dispatch(target, type, event);
    assert.deepEqual(p.stops, [true], `${target} ${type}: once`);
    const still = await page({ storage: new MemoryStorage(), listen: true, timers: true });
    still.api().on();
    still.dispatch(target, type, event);
    assert.deepEqual(still.stops, [], `${target} ${type}: while the Allow is live, no stop`);
  }
});

test('AN17: what the page listens for: the click before any other click handler', async () => {
  const p = await page({ storage: new MemoryStorage(), listen: true, timers: true });
  for (const l of ['document visibilitychange', 'window blur', 'window pagehide', 'window popstate', 'window click (capture)', 'window pageshow']) {
    assert.ok(p.listening().includes(l), l);
  }
});

// --- AN18: another page's answer hides this page's box ---------------------------------------
//
// When an answer is kept on another page (another tab, or before this page is restored from
// the back-forward cache), this page's box hides, so the after-answer line shows only on the
// page of the press. This page loads nothing because of another page's Allow.

test("AN18: an answer in another tab hides this tab's box; the tab of the press keeps its own", async () => {
  for (const action of ['on', 'off', 'hide'] as const) {
    const storage = new MemoryStorage();
    const a = await page({ storage, listen: true });
    const b = await page({ storage, listen: true });
    assert.equal(a.attrs.get('data-analytics-notice'), 'show');
    b.api()[action]();
    a.dispatchStorage(KEY);
    assert.equal(a.attrs.get('data-analytics-notice'), 'none', `${action}: tab A's box hides`);
    assert.equal(a.loads, 0, `${action}: tab A loads nothing`);
    b.dispatchStorage(KEY);
    if (action !== 'hide') assert.equal(b.attrs.get('data-analytics-notice'), 'show', `${action}: tab B keeps its after-answer body`);
  }
});

test('AN18: a page restored from the cache after an answer on another page does not show its box', async () => {
  for (const action of ['on', 'off'] as const) {
    const storage = new MemoryStorage();
    const p = await page({ storage, listen: true });
    const q = await page({ storage, listen: true });
    q.api()[action]();
    p.dispatch('window', 'pageshow', { persisted: false });
    assert.equal(p.attrs.get('data-analytics-notice'), 'show', `${action}: a fresh show is not a restore`);
    p.dispatch('window', 'pageshow', { persisted: true });
    assert.equal(p.attrs.get('data-analytics-notice'), 'none', `${action}: restored, the box hides`);
    assert.equal(p.loads, 0, `${action}: the restored page loads nothing`);
  }
});

// --- Fix round 3 (the seat's 7502068060) ----------------------------------------------------

test('AN18: the after-answer line shows only on the page of the latest press, a page that gave an earlier answer included', async () => {
  for (const [first, then] of [['on', 'off'], ['off', 'on']] as const) {
    const storage = new MemoryStorage();
    const a = await page({ storage, listen: true });
    const b = await page({ storage, listen: true });
    a.api()[first]();
    assert.equal(a.attrs.get('data-analytics-notice'), 'show', `${first}: tab A's after-answer body`);
    b.clock.now = T0 + 1000;
    b.api()[then]();
    a.dispatchStorage(KEY);
    assert.equal(a.attrs.get('data-analytics-notice'), 'none', `${first}, then ${then} in tab B: tab A's box hides`);
    b.dispatchStorage(KEY);
    assert.equal(b.attrs.get('data-analytics-notice'), 'show', `${first}, then ${then} in tab B: tab B, the latest press, keeps its own`);
  }
});

test("AN17: a navigation the page's own code starts, with no click, after a same-tab clear: the page stops first, and the navigation goes on", async () => {
  for (const method of ['pushState', 'replaceState'] as const) {
    const storage = new MemoryStorage();
    const p = await page({ storage, listen: true, timers: true, history: true });
    p.api().on();
    storage.data.clear();
    p.run(`window.history.${method}({}, '', '/badge')`);
    assert.deepEqual(p.stops, [true], `${method}: stopped`);
    assert.deepEqual(p.historyCalls, [`${method === 'pushState' ? 'push' : 'replace'} /badge`], `${method}: the navigation itself goes on`);
    const still = await page({ storage: new MemoryStorage(), listen: true, timers: true, history: true });
    still.api().on();
    still.run(`window.history.${method}({}, '', '/badge')`);
    assert.deepEqual(still.stops, [], `${method}: while the Allow is live, no stop`);
    assert.equal(still.historyCalls.length, 1);
  }
});

test('AN17: the lapse timer is set again past the largest delay, until the lapse, and stops the page there', async () => {
  const p = await page({ storage: new MemoryStorage(), listen: true, timers: true });
  p.api().on();
  let fired = 0;
  while (p.stops.length === 0 && fired < 20) {
    p.clock.now += TIMER_LIMIT;
    p.runTimers();
    fired++;
  }
  assert.ok(fired > 1, `set again (${fired} timers ran)`);
  assert.deepEqual(p.stops, [true], 'stopped at the lapse');
  assert.ok(p.clock.now >= SIX_MONTHS_AFTER_T0, 'and not before it');
});

test('AN17: a page that was allowed, restored from the cache after another page kept Don\'t allow, is stopped', async () => {
  const storage = new MemoryStorage();
  const p = await page({ storage, listen: true, timers: true });
  p.api().on();
  const q = await page({ storage, listen: true, timers: true });
  q.api().off();
  p.dispatch('window', 'pageshow', { persisted: true });
  assert.deepEqual(p.stops, [true]);
});

test('AN17: where storage is refused, no stop is asked of the tag, however often the page is read again', async () => {
  const p = await page({ tag: true, listen: true, timers: true, history: true });
  assert.deepEqual(p.api().read(), { usable: false, hidden: false, off: false });
  const before = p.queued();
  for (let i = 0; i < 10; i++) p.dispatch('window', 'click');
  p.dispatch('window', 'blur');
  p.dispatch('document', 'visibilitychange');
  p.dispatch('document', 'visibilitychange');
  p.run("window.history.pushState({}, '', '/badge')");
  assert.equal(p.queued(), before, 'nothing waits in the queue');
  assert.deepEqual(p.inserted, []);
});
