// typedstandards#85: Plausible's tag, built switched off, and the redaction it
// applies before anything is sent.
//
// WHAT IS DRIVEN.
//   - `resolveAnalytics`, the rule (the reference application's, without its
//     prior-era variable).
//   - `PLAUSIBLE_INIT`, the initializer the page renders, run in a `vm` context
//     beside a transcription of the vendor script's start-up
//     (plausible/analytics `tracker/src/plausible.js:58-65` at 0855e286), in
//     both orders the two scripts can run in. The `transformRequest` that the
//     vendor's `init` receives is the function every redaction case below
//     drives, so what is tested is the bytes the browser runs. The context holds
//     `URL` and a stand-in for the page's analytics script reporting an Allow
//     kept, and nothing else, so the function cannot read `location`.
//   - `AnalyticsTags` and `PrivacyStatement`, the real components, rendered to
//     static markup with `react-dom/server`. The test runner does not load TSX,
//     so a load hook transpiles `.tsx` files with the TypeScript compiler, and a
//     resolve hook maps the `@/` alias to `src/`. Nothing is stubbed.
//   - `layout.tsx` and `privacy/page.tsx`, read as text and parsed: both render
//     from `SITE_ANALYTICS`, the one constant `site-analytics.ts` resolves; and
//     `next.config.ts`, which fixes both variables at build.
// What Next emits from these is measured against a built `.next/`, with the
// variables set and unset, in the pull request; not here.
//
// THE VENDOR'S PAYLOAD (`tracker/src/track.js:86-157` at 0855e286): `n` the
// event name, `v` the script version, `u` the page address, `d` the site
// domain, `r` the referrer or null, `p` properties when an event has them.
// Synthetic values below: example.org is reserved; ids are hex.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { registerHooks } from 'node:module';
import { fileURLToPath, pathToFileURL } from 'node:url';
import ts from 'typescript';
import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import {
  ANALYTICS_SERVICES,
  dashboardLabel,
  PLAUSIBLE_INIT,
  PLAUSIBLE_QUEUE,
  PLAUSIBLE_REDACT,
  plausibleScriptSrc,
  resolveAnalytics,
  type AnalyticsConfig,
} from './analytics.ts';

const SRC = fileURLToPath(new URL('..', import.meta.url));

registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier.startsWith('@/')) {
      const base = path.join(SRC, specifier.slice(2));
      for (const candidate of [base, `${base}.ts`, `${base}.tsx`]) {
        if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
          return { url: pathToFileURL(candidate).href, shortCircuit: true };
        }
      }
    }
    return nextResolve(specifier, context);
  },
  load(url, context, nextLoad) {
    if (url.startsWith('file:') && url.endsWith('.tsx')) {
      const file = fileURLToPath(url);
      const out = ts.transpileModule(fs.readFileSync(file, 'utf8'), {
        fileName: file,
        compilerOptions: { jsx: ts.JsxEmit.ReactJSX, module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
      });
      return { format: 'module', source: out.outputText, shortCircuit: true };
    }
    return nextLoad(url, context);
  },
});

// Imported after the hooks are registered: they are what load these two files.
const { AnalyticsTags } = await import('@/components/AnalyticsTags');
const { PrivacyStatement } = await import('@/components/PrivacyStatement');

const SERVICE = 'NEXT_PUBLIC_ANALYTICS_SERVICE';
const ID = 'NEXT_PUBLIC_ANALYTICS_ID';
const TEST_ID = 'pa-testkeyabcdef0123456';
const TEST_CONFIG: AnalyticsConfig = { service: 'plausible', id: TEST_ID };

// --- The rule ---------------------------------------------------------------

test('the rule: nothing unless both are set and the service is known', () => {
  assert.deepEqual([...ANALYTICS_SERVICES], ['plausible']);
  const cases: [Record<string, string>, AnalyticsConfig | null][] = [
    [{}, null],
    [{ [SERVICE]: '', [ID]: '' }, null],
    [{ [SERVICE]: '   ', [ID]: '\t' }, null],
    [{ [SERVICE]: 'plausible' }, null],
    [{ [ID]: TEST_ID }, null],
    [{ [SERVICE]: 'plausible', [ID]: '  ' }, null],
    [{ [SERVICE]: 'google-analytics', [ID]: TEST_ID }, null],
    [{ [SERVICE]: 'Plausible', [ID]: TEST_ID }, null],
    [{ [SERVICE]: 'plausible', [ID]: TEST_ID }, TEST_CONFIG],
    [{ [SERVICE]: ' plausible ', [ID]: ` ${TEST_ID} ` }, TEST_CONFIG],
  ];
  for (const [env, expected] of cases) {
    assert.deepEqual(resolveAnalytics(env), expected, JSON.stringify(env));
  }
});

// --- The initializer --------------------------------------------------------

// plausible/analytics lib/plausible_web/live/installation/instructions.ex:181 at
// 0855e286, the first line of the vendor's inline initializer.
const VENDOR_QUEUE_LINE =
  'window.plausible=window.plausible||function(){(plausible.q=plausible.q||[]).push(arguments)},plausible.init=plausible.init||function(i){plausible.o=i||{}};';

// tracker/src/plausible.js:58-65 at 0855e286, the web script's start-up, with
// its `init` replaced by one that records the options it is given.
const VENDOR_STARTUP = 'window.plausible=(window.plausible||{});if(plausible.o){__init(plausible.o)}plausible.init=__init;';

type Payload = Record<string, unknown>;
type Transform = (payload: Payload) => Payload | null;

/**
 * Run the initializer and the vendor's start-up in `order`, in a page whose analytics
 * script reports an Allow kept (the gate fails closed without one); the options `init` received.
 */
function initOptions(order: 'initializer first' | 'script first'): unknown[] {
  const received: unknown[] = [];
  const allowed = { read: () => ({ usable: true, hidden: false, off: false }) };
  const sandbox: Record<string, unknown> = { URL, __init: (options: unknown) => received.push(options), __typedstandardsAnalytics: allowed };
  sandbox.window = sandbox;
  const context = vm.createContext(sandbox);
  const scripts = order === 'initializer first' ? [PLAUSIBLE_INIT, VENDOR_STARTUP] : [VENDOR_STARTUP, PLAUSIBLE_INIT];
  for (const script of scripts) vm.runInContext(script, context);
  return received;
}

function shippedTransform(): Transform {
  const [options] = initOptions('initializer first');
  const transform = (options as { transformRequest?: unknown }).transformRequest;
  assert.equal(typeof transform, 'function');
  return transform as Transform;
}

// The send gate (IMPL TS-143; the seat's ruling 7227111427, "the off stops the loader
// and every send, ahead of the redaction"): transformRequest asks the page's analytics
// script (`ANALYTICS_CHOICE_SCRIPT`, analytics-notice.ts) whether the reader allowed
// analytics, and whether this browser keeps the site's storage (the owner's B,
// 7245138073), and hands the payload to the redaction, whose bytes are unchanged, only
// then. Without the page's script, or when reading the choice fails, it drops the event.
const SEND_GATE =
  'function(payload){var a=window.__typedstandardsAnalytics,m=null;' +
  'try{m=a&&typeof a.read==="function"?a.read():null}catch(e){m=null}' +
  'if(!m||typeof m!=="object"||m.usable!==true||m.off!==false)return null;' +
  `return(${PLAUSIBLE_REDACT})(payload)}`;

test("the initializer is the vendor's first line, then init with transformRequest", () => {
  assert.equal(PLAUSIBLE_QUEUE, VENDOR_QUEUE_LINE);
  // C8 = A: no outbound-link, file-download or form-submission event is sent.
  assert.equal(
    PLAUSIBLE_INIT as string,
    `${VENDOR_QUEUE_LINE}\nplausible.init({transformRequest:${SEND_GATE},outboundLinks:false,fileDownloads:false,formSubmissions:false})`,
  );
  assert.ok(!PLAUSIBLE_INIT.includes('<'), 'nothing in it can close the script element');
});

for (const order of ['initializer first', 'script first'] as const) {
  test(`${order}: the vendor's init runs once, with transformRequest, so the first pageview is redacted`, () => {
    const received = initOptions(order);
    assert.equal(received.length, 1);
    const options = received[0] as Record<string, unknown>;
    assert.deepEqual(Object.keys(options), ['transformRequest', 'outboundLinks', 'fileDownloads', 'formSubmissions']);
    assert.equal(typeof options.transformRequest, 'function');
    assert.deepEqual([options.outboundLinks, options.fileDownloads, options.formSubmissions], [false, false, false]);
  });
}

// --- The redaction ----------------------------------------------------------

const SITE = 'https://typedstandards.org';
const HASH = 'a3f1c0de'.repeat(8);
const COMMITMENT = `https://example.org/api/records/${HASH}/commitment`;

function pageview(u: string, r: string | null = null): Payload {
  return { n: 'pageview', v: 1, u, d: 'typedstandards.org', r };
}

test('a record page, at either depth, is sent as /verify/[record]', () => {
  const transform = shippedTransform();
  for (const address of [`${SITE}/verify/${HASH}`, `${SITE}/verify/example.org/${HASH}`]) {
    assert.deepEqual(transform(pageview(address)), pageview(`${SITE}/verify/[record]`), address);
  }
});

test('/verify with each query form is sent as /verify', () => {
  const transform = shippedTransform();
  for (const query of [
    `?url=${encodeURIComponent(COMMITMENT)}`,
    `?hash=${HASH}`,
    `?hash=${HASH}&host=${encodeURIComponent('https://example.org')}`,
  ]) {
    assert.deepEqual(transform(pageview(`${SITE}/verify${query}`)), pageview(`${SITE}/verify`), query);
  }
});

test('a referrer on this site’s /verify is redacted the same way', () => {
  const transform = shippedTransform();
  const cases: [string, string][] = [
    [`${SITE}/verify?url=${encodeURIComponent(COMMITMENT)}`, `${SITE}/verify`],
    [`${SITE}/verify?hash=${HASH}&host=${encodeURIComponent('https://example.org')}`, `${SITE}/verify`],
    [`${SITE}/verify/${HASH}`, `${SITE}/verify/[record]`],
    [`${SITE}/verify/example.org/${HASH}`, `${SITE}/verify/[record]`],
    [`http://typedstandards.org/verify/${HASH}`, 'http://typedstandards.org/verify/[record]'],
  ];
  for (const [referrer, expected] of cases) {
    assert.deepEqual(transform(pageview(`${SITE}/badge`, referrer)), pageview(`${SITE}/badge`, expected), referrer);
  }
});

test('decoys: another page of this site, and an outside referrer, are sent as the script built them', () => {
  const transform = shippedTransform();
  const decoys: Payload[] = [
    pageview(`${SITE}/`),
    pageview(`${SITE}/badge?utm_source=newsletter&ref=example`),
    pageview(`${SITE}/examples#top`),
    pageview(`${SITE}/verifying`),
    pageview(`${SITE}/badge`, `${SITE}/roadmap?utm_campaign=launch`),
    pageview(`${SITE}/`, `https://example.org/verify/${HASH}?url=x`),
    { n: 'Outbound Link: Click', v: 1, u: `${SITE}/examples`, d: 'typedstandards.org', r: null, p: { url: 'https://example.org/' } },
  ];
  for (const decoy of decoys) {
    const expected = structuredClone(decoy);
    assert.deepEqual(transform(decoy), expected, JSON.stringify(decoy));
  }
});

test('a verify page and an outside referrer: the page is redacted, the referrer is not', () => {
  const transform = shippedTransform();
  const outside = `https://example.org/post?id=${HASH}`;
  assert.deepEqual(transform(pageview(`${SITE}/verify/${HASH}`, outside)), pageview(`${SITE}/verify/[record]`, outside));
});

test("an event from a verify page carries no properties, so no link's address", () => {
  const transform = shippedTransform();
  const click = {
    n: 'Outbound Link: Click',
    v: 1,
    u: `${SITE}/verify/example.org/${HASH}`,
    d: 'typedstandards.org',
    r: null,
    p: { url: COMMITMENT },
  };
  assert.deepEqual(transform(click), {
    n: 'Outbound Link: Click',
    v: 1,
    u: `${SITE}/verify/[record]`,
    d: 'typedstandards.org',
    r: null,
  });
});

test('every path under /verify, any case, with its fragment, is redacted', () => {
  const transform = shippedTransform();
  const cases: [string, string][] = [
    [`${SITE}/verify`, `${SITE}/verify`],
    [`${SITE}/verify#${HASH}`, `${SITE}/verify`],
    [`${SITE}/Verify/${HASH}`, `${SITE}/verify/[record]`],
    [`${SITE}/verify/a/b/${HASH}`, `${SITE}/verify/[record]`],
    [`${SITE}/verify/${HASH}?utm_source=x#frag`, `${SITE}/verify/[record]`],
  ];
  for (const [address, expected] of cases) {
    assert.deepEqual(transform(pageview(address)), pageview(expected), address);
  }
});

test('an address that does not parse: the page drops the event, the referrer is dropped', () => {
  const transform = shippedTransform();
  assert.equal(transform(pageview('not a url')), null);
  assert.deepEqual(transform(pageview(`${SITE}/badge`, 'not a url')), pageview(`${SITE}/badge`, null));
});

// IMPL TS-143 (the seat's ruling 7227111427): the redaction stays byte for byte as
// typedstandards#183 merged it (main a59453c1: 565 characters).
test('the redaction is byte-pinned', () => {
  const digest = createHash('sha256').update(PLAUSIBLE_REDACT).digest('hex');
  assert.equal(digest, '59320550cbd064cfbef64d08a728bdd0bf637585b2ff1a8fc8527578d2809c54');
});

// --- The tag ----------------------------------------------------------------

function markup(element: unknown): string {
  return renderToStaticMarkup(element as Parameters<typeof renderToStaticMarkup>[0]);
}

test('unset: the tag renders nothing', () => {
  assert.equal(markup(createElement(AnalyticsTags, { config: resolveAnalytics({}) })), '');
});

test('set: the vendor script and the initializer carrying transformRequest', () => {
  const config = resolveAnalytics({ [SERVICE]: 'plausible', [ID]: TEST_ID });
  const html = markup(createElement(AnalyticsTags, { config }));
  assert.equal(plausibleScriptSrc(TEST_ID), `https://plausible.io/js/${TEST_ID}.js`);
  assert.equal(
    html,
    `<script id="plausible-init">${PLAUSIBLE_INIT}</script>` +
      `<script id="plausible-load">${loaderFor(`https://plausible.io/js/${TEST_ID}.js`)}</script>`,
  );
  assert.ok(html.includes('plausible.init({transformRequest:function(payload){'));
});

// --- The off: the loader and the send gate (IMPL TS-143) -----------------------
//
// The vendor's script is inserted by a loader, not by a static element, so a
// reader who turned analytics off is not sent to plausible.io from the next
// page they open (S60[1]); the gate above drops every event the moment the off
// is kept, on the page in view and on pages opened without a reload.

/** The loader the tag renders, for a script address (a literal copy: it pins the bytes). */
function loaderFor(src: string): string {
  return (
    `(function(){var src=${JSON.stringify(src).replace(/</g, '\\u003c')};` +
    'function load(){var a=window.__typedstandardsAnalytics,m=null;' +
    'try{m=a&&typeof a.read==="function"?a.read():null}catch(e){m=null}' +
    'if(!m||typeof m!=="object"||m.usable!==true||m.off!==false)return;' +
    'if(document.getElementById("plausible-script"))return;' +
    'var s=document.createElement("script");s.id="plausible-script";s.async=true;s.src=src;' +
    'document.head.appendChild(s)}' +
    'var end="https://plausible.io/api/event";' +
    'function stop(){var p=window.plausible,f=window.fetch;if(typeof p!=="function"||typeof f!=="function")return;' +
    'window.fetch=function(u,o){if(u===end&&o&&o.method==="POST")return Promise.resolve(new Response(null,{status:202}));' +
    'return f.apply(this,arguments)};' +
    'try{p("pageview")}finally{window.fetch=f}}' +
    'window.__typedstandardsAnalyticsLoad=load;window.__typedstandardsAnalyticsStop=stop;load()})()'
  );
}

/** The loader the tag renders, run in a page whose analytics script is `api`; the scripts it inserted. */
function runLoader(config: AnalyticsConfig, api: unknown, times = 1): { id: string; async: boolean; src: string }[] {
  const html = markup(createElement(AnalyticsTags, { config }));
  const match = /<script id="plausible-load">([\s\S]*?)<\/script>/.exec(html);
  assert.ok(match, 'the tag renders the loader');
  const inserted: { id: string; async: boolean; src: string }[] = [];
  const document = {
    getElementById: (id: string) => inserted.find((s) => s.id === id) ?? null,
    createElement: () => ({ id: '', async: false, src: '' }),
    head: { appendChild: (s: { id: string; async: boolean; src: string }) => inserted.push(s) },
  };
  const sandbox: Record<string, unknown> = { document };
  sandbox.window = sandbox;
  if (api !== undefined) sandbox.__typedstandardsAnalytics = api;
  const context = vm.createContext(sandbox);
  vm.runInContext(match[1], context);
  for (let i = 1; i < times; i++) vm.runInContext('window.__typedstandardsAnalyticsLoad()', context);
  return inserted;
}

const offApi = { read: () => ({ usable: true, hidden: false, off: true }) };
const onApi = { read: () => ({ usable: true, hidden: false, off: false }) };
// A browser that refuses this site's storage (the owner's B, 7245138073).
const refusedApi = { read: () => ({ usable: false, hidden: false, off: false }) };

test('the loader inserts the vendor script, async, once, only when the reader allowed analytics', () => {
  const script = { id: 'plausible-script', async: true, src: `https://plausible.io/js/${TEST_ID}.js` };
  assert.deepEqual(runLoader(TEST_CONFIG, onApi), [script]);
  assert.deepEqual(runLoader(TEST_CONFIG, undefined), [], 'without the page script: nothing');
  assert.deepEqual(runLoader(TEST_CONFIG, onApi, 3), [script], 'loading again inserts nothing more');
  assert.deepEqual(runLoader(TEST_CONFIG, offApi), [], 'off: no request to plausible.io');
});

test('the loader carries the script key as a string, whatever it holds', () => {
  const id = 'pa-x"</script><script>alert(1)//';
  const config = resolveAnalytics({ [SERVICE]: 'plausible', [ID]: id }) as AnalyticsConfig;
  const html = markup(createElement(AnalyticsTags, { config }));
  assert.ok(!html.includes('</script><script>alert'), 'the key cannot close the element');
  assert.deepEqual(runLoader(config, onApi).map((s) => s.src), [`https://plausible.io/js/${id}.js`]);
});

/** The transformRequest the vendor's init receives, in a page whose analytics script is `api`. */
function gatedTransform(api: unknown): Transform {
  const received: unknown[] = [];
  const sandbox: Record<string, unknown> = { URL, __init: (options: unknown) => received.push(options) };
  sandbox.window = sandbox;
  if (api !== undefined) sandbox.__typedstandardsAnalytics = api;
  const context = vm.createContext(sandbox);
  for (const script of [PLAUSIBLE_INIT, VENDOR_STARTUP]) vm.runInContext(script, context);
  return (received[0] as { transformRequest: Transform }).transformRequest;
}

test('B: where the browser refuses storage, the loader inserts nothing and the gate drops every event', () => {
  assert.deepEqual(runLoader(TEST_CONFIG, refusedApi), [], 'no request to plausible.io');
  assert.deepEqual(runLoader(TEST_CONFIG, refusedApi, 3), [], 'not even when asked to load again');
  const transform = gatedTransform(refusedApi);
  for (const event of [pageview(`${SITE}/`), pageview(`${SITE}/verify/${HASH}`)]) {
    assert.equal(transform(structuredClone(event)), null, JSON.stringify(event));
  }
});

test('the gate: off, every event is dropped, from any page', () => {
  const transform = gatedTransform(offApi);
  for (const event of [
    pageview(`${SITE}/`),
    pageview(`${SITE}/verify/example.org/${HASH}`),
    { n: 'engagement', v: 1, u: `${SITE}/badge`, d: 'typedstandards.org', r: null },
  ]) {
    assert.equal(transform(structuredClone(event)), null, JSON.stringify(event));
  }
});

test('the gate: on, the event goes to the redaction unchanged; without the page script, it is dropped', () => {
  const redact = shippedTransform();
  for (const api of [onApi, undefined]) {
    const transform = gatedTransform(api);
    for (const event of [pageview(`${SITE}/badge`), pageview(`${SITE}/verify?url=${COMMITMENT}`, `${SITE}/verify/${HASH}`)]) {
      assert.deepEqual(transform(structuredClone(event)), api ? redact(structuredClone(event)) : null, JSON.stringify(event));
    }
  }
});

test('the gate reads the off at each event: turned off on the page in view, the next event is dropped', () => {
  let off = false;
  const transform = gatedTransform({ read: () => ({ usable: true, hidden: false, off }) });
  assert.notEqual(transform(pageview(`${SITE}/`)), null);
  off = true;
  assert.equal(transform(pageview(`${SITE}/roadmap`)), null);
});

// --- The off stops the page in view (IMPL TS-143b) ------------------------------
//
// The seat's ruling 7258719073 ("the off should stop the page in view as well"), on the
// premises 7264185848, read 7264226452. The vendor's script (v37, as typedstandards.org
// serves it, planning `temp/ts143/evidence/prod/plausible-pa-v37.js` c00b8ee9…) sends
// its `engagement` events without `transformRequest`, so the gate cannot drop them; it
// stops sending them on a page whose pageview the gate dropped. Asking it for that
// pageview first flushes the page's engagement, which it posts through the global
// `fetch` within the same call. So the loader leaves a stop: it asks the vendor for one
// pageview, and while that one call runs, `fetch` answers POSTs to the vendor's event
// endpoint here, without sending them. Every other request goes to the page's own
// `fetch`, which is put back when the call returns or throws.

const EVENT_ENDPOINT = 'https://plausible.io/api/event';

interface StopPage {
  sandbox: Record<string, unknown>;
  ownFetch: (...args: unknown[]) => unknown;
  /** What the vendor was asked for. */
  asked: unknown[][];
  /** What reached the page's own fetch. */
  sent: unknown[][];
  /** What the vendor's own sends returned, inside its call. */
  answers: unknown[];
  stop(): unknown;
}

/**
 * The tag's loader, run in a page with a vendor function (or none). The vendor stand-in
 * sends, through the global `fetch` at call time, what the real one sends when asked for
 * a pageview on a page it is counting: the page's engagement, by POST to its endpoint;
 * and two decoys, a GET to that address and a request elsewhere.
 */
function stopPage(vendor: 'sends' | 'throws' | 'none'): StopPage {
  const html = markup(createElement(AnalyticsTags, { config: TEST_CONFIG }));
  const match = /<script id="plausible-load">([\s\S]*?)<\/script>/.exec(html);
  assert.ok(match, 'the tag renders the loader');
  const asked: unknown[][] = [];
  const sent: unknown[][] = [];
  const answers: unknown[] = [];
  const ownFetch = (...args: unknown[]) => {
    sent.push(args);
    return Promise.resolve({ status: 200 });
  };
  const document = {
    getElementById: () => null,
    createElement: () => ({ id: '', async: false, src: '' }),
    head: { appendChild: () => undefined },
  };
  const sandbox: Record<string, unknown> = { document, fetch: ownFetch, Response, __typedstandardsAnalytics: onApi };
  sandbox.window = sandbox;
  const call = (...args: unknown[]) => (sandbox.fetch as (...a: unknown[]) => unknown)(...args);
  if (vendor !== 'none') {
    sandbox.plausible = (...args: unknown[]) => {
      asked.push(args);
      answers.push(call(EVENT_ENDPOINT, { method: 'POST', headers: { 'Content-Type': 'text/plain' }, keepalive: true, body: '{"n":"engagement"}' }));
      call(EVENT_ENDPOINT, { method: 'GET' });
      call('https://example.org/api/records/a3f1c0de/commitment');
      if (vendor === 'throws') throw new Error('vendor failure');
    };
  }
  const context = vm.createContext(sandbox);
  vm.runInContext(match[1], context);
  return {
    sandbox,
    ownFetch,
    asked,
    sent,
    answers,
    stop: () => vm.runInContext('window.__typedstandardsAnalyticsStop()', context),
  };
}

test('the stop asks the vendor for one pageview, and answers its event post here, sending nothing', async () => {
  const p = stopPage('sends');
  p.stop();
  assert.deepEqual(p.asked, [['pageview']]);
  assert.equal(p.answers.length, 1);
  assert.equal(((await p.answers[0]) as { status: number }).status, 202, 'the vendor reads its post as received');
  assert.deepEqual(
    p.sent.map((args) => [args[0], (args[1] as { method?: string } | undefined)?.method ?? 'GET']),
    [
      [EVENT_ENDPOINT, 'GET'],
      ['https://example.org/api/records/a3f1c0de/commitment', 'GET'],
    ],
    'only the POST to the event endpoint is answered here; every other request is sent',
  );
  assert.equal(p.sandbox.fetch, p.ownFetch, "the page's own fetch is back");
});

test("the stop leaves no wrapper: after it, the page's fetch is its own, for every request", () => {
  const p = stopPage('sends');
  p.stop();
  p.sent.length = 0;
  (p.sandbox.fetch as (...a: unknown[]) => unknown)(EVENT_ENDPOINT, { method: 'POST', body: '{}' });
  assert.deepEqual(p.sent.map((args) => args[0]), [EVENT_ENDPOINT], 'outside the call, nothing is answered here');
});

test("the stop puts the page's fetch back even when the vendor throws", () => {
  const p = stopPage('throws');
  assert.throws(() => p.stop(), /vendor failure/);
  assert.equal(p.sandbox.fetch, p.ownFetch);
});

test('without the vendor function the stop does nothing', () => {
  const p = stopPage('none');
  p.stop();
  assert.deepEqual(p.sent, []);
  assert.equal(p.sandbox.fetch, p.ownFetch);
});

// --- Wiring: one constant, read by the layout and by /privacy ---------------

function parse(relative: string): ts.SourceFile {
  const file = path.join(SRC, relative);
  return ts.createSourceFile(file, fs.readFileSync(file, 'utf8'), ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);
}

/** The names a file imports from `module`. */
function importsFrom(source: ts.SourceFile, module: string): string[] {
  const names: string[] = [];
  for (const statement of source.statements) {
    if (
      ts.isImportDeclaration(statement) &&
      ts.isStringLiteral(statement.moduleSpecifier) &&
      statement.moduleSpecifier.text === module &&
      statement.importClause?.namedBindings &&
      ts.isNamedImports(statement.importClause.namedBindings)
    ) {
      for (const element of statement.importClause.namedBindings.elements) names.push(element.name.text);
    }
  }
  return names;
}

/** Each `<tag attribute={identifier} />` in the file, with the tag names of its JSX ancestors. */
function usages(source: ts.SourceFile, tag: string, attribute: string): { value: string; ancestors: string[] }[] {
  const found: { value: string; ancestors: string[] }[] = [];
  const visit = (node: ts.Node, ancestors: string[]): void => {
    if (ts.isJsxSelfClosingElement(node) && node.tagName.getText(source) === tag) {
      for (const property of node.attributes.properties) {
        if (
          ts.isJsxAttribute(property) &&
          property.name.getText(source) === attribute &&
          property.initializer &&
          ts.isJsxExpression(property.initializer) &&
          property.initializer.expression
        ) {
          found.push({ value: property.initializer.expression.getText(source), ancestors });
        }
      }
    }
    const next = ts.isJsxElement(node) ? [...ancestors, node.openingElement.tagName.getText(source)] : ancestors;
    ts.forEachChild(node, (child) => visit(child, next));
  };
  visit(source, []);
  return found;
}

test('the root layout, the only layout, renders the tag from SITE_ANALYTICS inside <body>', () => {
  const layouts: string[] = [];
  const walk = (dir: string): void => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (/^layout\.(tsx|ts|jsx|js)$/.test(entry.name)) layouts.push(path.relative(SRC, full));
    }
  };
  walk(path.join(SRC, 'app'));
  assert.deepEqual(layouts, [path.join('app', 'layout.tsx')]);

  const layout = parse('app/layout.tsx');
  assert.deepEqual(importsFrom(layout, '@/lib/site-analytics'), ['SITE_ANALYTICS']);
  const tags = usages(layout, 'AnalyticsTags', 'config');
  assert.equal(tags.length, 1);
  assert.equal(tags[0].value, 'SITE_ANALYTICS');
  assert.deepEqual(tags[0].ancestors.slice(0, 2), ['html', 'body']);
});

// IMPL TS-143b, finding 1 (premises 7264185848, read 7264226452): where a page reaches the
// browser in pieces, the browser could paint it before the notice's script, at the end of
// the page, had placed the notice, and the in-flow notice then moved the page. A
// render-blocking hint holds the first render until the parser has passed the element it
// names. Chromium (124 on) and Safari (18.2 on) release the render once that element
// exists, before its end tag (measured), so the hint names the element after the
// notice's script: the tag's initializer, `#plausible-init`. By then the script has run.

/** Each `<link>` in the file: its string attributes, and the left side of the `&&` it renders under. */
function links(source: ts.SourceFile): { attributes: Record<string, string>; under: string | null }[] {
  const found: { attributes: Record<string, string>; under: string | null }[] = [];
  const visit = (node: ts.Node): void => {
    if (ts.isJsxSelfClosingElement(node) && node.tagName.getText(source) === 'link') {
      const attributes: Record<string, string> = {};
      for (const property of node.attributes.properties) {
        if (ts.isJsxAttribute(property) && property.initializer && ts.isStringLiteral(property.initializer)) {
          attributes[property.name.getText(source)] = property.initializer.text;
        }
      }
      let under: string | null = null;
      for (let up: ts.Node | undefined = node.parent; up; up = up.parent) {
        if (ts.isBinaryExpression(up) && up.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken) {
          under = up.left.getText(source);
          break;
        }
      }
      found.push({ attributes, under });
    }
    ts.forEachChild(node, visit);
  };
  visit(source);
  return found;
}

test("the first render waits for the notice's place: a render-blocking hint names the element after its script", () => {
  assert.deepEqual(links(parse('app/layout.tsx')), [
    { attributes: { rel: 'expect', href: '#plausible-init', blocking: 'render' }, under: 'SITE_ANALYTICS' },
  ]);
  // The element it names is the tag's first, and nothing renders between the notice's
  // script and the tag.
  assert.ok(markup(createElement(AnalyticsTags, { config: TEST_CONFIG })).startsWith('<script id="plausible-init">'));
  const layout = fs.readFileSync(path.join(SRC, 'app', 'layout.tsx'), 'utf8');
  const choice = layout.indexOf('<script id="analytics-choice"');
  const tags = layout.indexOf('<AnalyticsTags');
  assert.ok(choice > 0 && tags > choice);
  const between = layout.slice(layout.indexOf('/>', choice) + 2, tags);
  assert.doesNotMatch(between, /<[A-Za-z]/, 'no element between them');
});

test('/privacy renders its statement from the same SITE_ANALYTICS, and the footer links to it', () => {
  const page = parse('app/privacy/page.tsx');
  assert.deepEqual(importsFrom(page, '@/lib/site-analytics'), ['SITE_ANALYTICS']);
  const statements = usages(page, 'PrivacyStatement', 'analytics');
  assert.deepEqual(statements.map((s) => s.value), ['SITE_ANALYTICS']);

  const layout = fs.readFileSync(path.join(SRC, 'app/layout.tsx'), 'utf8');
  const footer = layout.slice(layout.indexOf('<footer'), layout.indexOf('</footer>'));
  assert.match(footer, /<Link href="\/privacy"[^>]*>\s*Privacy\s*<\/Link>/);
});

test('site-analytics reads each variable by its literal name', () => {
  const source = fs.readFileSync(path.join(SRC, 'lib/site-analytics.ts'), 'utf8');
  assert.match(source, /NEXT_PUBLIC_ANALYTICS_SERVICE: process\.env\.NEXT_PUBLIC_ANALYTICS_SERVICE,/);
  assert.match(source, /NEXT_PUBLIC_ANALYTICS_ID: process\.env\.NEXT_PUBLIC_ANALYTICS_ID,/);
});

// Without these, Next 16's server build leaves `process.env.NEXT_PUBLIC_…` as a
// read at render time, so the dynamic /verify routes decide per request while
// /privacy, prerendered, keeps the build's values (measured: a build without
// the variables, served with them set, rendered the tag on six /verify
// responses and on no prerendered page).
test('next.config.ts fixes both variables at build, unset as ""', () => {
  const source = fs.readFileSync(path.join(SRC, '..', 'next.config.ts'), 'utf8');
  const env = source.slice(source.indexOf('env: {'), source.indexOf('}', source.indexOf('env: {')));
  assert.match(env, /NEXT_PUBLIC_ANALYTICS_SERVICE: process\.env\.NEXT_PUBLIC_ANALYTICS_SERVICE \?\? "",/);
  assert.match(env, /NEXT_PUBLIC_ANALYTICS_ID: process\.env\.NEXT_PUBLIC_ANALYTICS_ID \?\? "",/);
  assert.equal(resolveAnalytics({ [SERVICE]: '', [ID]: '' }), null);
});

// --- The privacy page's analytics section -----------------------------------

test('/privacy, unset: no analytics section, and no word of Plausible', () => {
  const html = markup(createElement(PrivacyStatement, { analytics: resolveAnalytics({}) }));
  assert.ok(html.includes('data-statement="storage"'), 'the page renders');
  assert.doesNotMatch(html, /plausible/i);
  assert.doesNotMatch(html, /id="analytics"/);
  assert.doesNotMatch(html, /data-statement="analytics-/);
  assert.match(html, /Apart from the requests the verifier makes for a record you check, this site&#x27;s pages ask/);
});

test('/privacy, one variable without the other: still no analytics section', () => {
  for (const env of [{ [SERVICE]: 'plausible' }, { [ID]: TEST_ID }, { [SERVICE]: 'other', [ID]: TEST_ID }]) {
    const html = markup(createElement(PrivacyStatement, { analytics: resolveAnalytics(env) }));
    assert.doesNotMatch(html, /plausible/i, JSON.stringify(env));
  }
});

test('/privacy, set: the analytics section names the redaction and a way to object', () => {
  const html = markup(createElement(PrivacyStatement, { analytics: resolveAnalytics({ [SERVICE]: 'plausible', [ID]: TEST_ID }) }));
  assert.match(html, /<section id="analytics"/);
  for (const id of ['analytics-what', 'analytics-redaction', 'analytics-vendor', 'analytics-objection']) {
    assert.ok(html.includes(`data-statement="${id}"`), id);
  }
  const redaction = html.slice(html.indexOf('data-statement="analytics-redaction"'));
  assert.match(redaction, /<code class="font-mono">\/verify<\/code>/);
  assert.match(redaction, /<code class="font-mono">\/verify\/\[record\]<\/code>/);
  assert.match(html, /href="https:\/\/plausible\.io\/data-policy"/);
  assert.match(html, /href="https:\/\/plausible\.io\/docs\/excluding-localstorage"/);
  assert.match(html, /and the analytics described below, this site&#x27;s pages ask/);
  assert.doesNotMatch(html, new RegExp(TEST_ID), 'the page does not print the script key');
});

// --- The public dashboard link (ruling D7; the seat's amendment on #85, 7146352815)
//
// A third, optional variable holds the dashboard's address. It rides on the
// tag's config: set alone it renders nothing, and unset the analytics section
// is as it was without it. Synthetic address: example.org is reserved.

const DASHBOARD = 'NEXT_PUBLIC_ANALYTICS_DASHBOARD_URL';
const TEST_DASHBOARD = 'https://plausible.io/example.org';
const ALL_THREE = { [SERVICE]: 'plausible', [ID]: TEST_ID, [DASHBOARD]: TEST_DASHBOARD };

test('the dashboard address: kept only beside the tag, and only as an https: address', () => {
  assert.deepEqual(resolveAnalytics(ALL_THREE), { ...TEST_CONFIG, dashboardUrl: TEST_DASHBOARD });
  assert.deepEqual(resolveAnalytics({ ...ALL_THREE, [DASHBOARD]: `  ${TEST_DASHBOARD}  ` }), {
    ...TEST_CONFIG,
    dashboardUrl: TEST_DASHBOARD,
  });
  // Alone, or beside half of the pair, or beside an unknown service: nothing.
  for (const env of [
    { [DASHBOARD]: TEST_DASHBOARD },
    { [SERVICE]: 'plausible', [DASHBOARD]: TEST_DASHBOARD },
    { [ID]: TEST_ID, [DASHBOARD]: TEST_DASHBOARD },
    { [SERVICE]: 'other', [ID]: TEST_ID, [DASHBOARD]: TEST_DASHBOARD },
  ]) {
    assert.equal(resolveAnalytics(env), null, JSON.stringify(env));
  }
  // Beside the tag, anything but an absolute https: address is dropped; the tag stays.
  for (const value of ['', '   ', 'http://plausible.io/example.org', 'plausible.io/example.org', '/stats', 'javascript:alert(1)']) {
    assert.deepEqual(resolveAnalytics({ ...ALL_THREE, [DASHBOARD]: value }), TEST_CONFIG, JSON.stringify(value));
  }
});

test('dashboardLabel: host and path, without scheme, query or trailing slash', () => {
  assert.equal(dashboardLabel(TEST_DASHBOARD), 'plausible.io/example.org');
  assert.equal(dashboardLabel(`${TEST_DASHBOARD}/`), 'plausible.io/example.org');
  assert.equal(dashboardLabel(`${TEST_DASHBOARD}?period=30d`), 'plausible.io/example.org');
});

test('the tag is the same with or without a dashboard address', () => {
  const without = markup(createElement(AnalyticsTags, { config: resolveAnalytics({ [SERVICE]: 'plausible', [ID]: TEST_ID }) }));
  const withDashboard = markup(createElement(AnalyticsTags, { config: resolveAnalytics(ALL_THREE) }));
  assert.equal(withDashboard, without);
  assert.equal(markup(createElement(AnalyticsTags, { config: resolveAnalytics({ [DASHBOARD]: TEST_DASHBOARD }) })), '');
});

test('the dashboard variable is read by its literal name and fixed at build like the other two', () => {
  const site = fs.readFileSync(path.join(SRC, 'lib/site-analytics.ts'), 'utf8');
  assert.match(site, /NEXT_PUBLIC_ANALYTICS_DASHBOARD_URL: process\.env\.NEXT_PUBLIC_ANALYTICS_DASHBOARD_URL,/);
  const config = fs.readFileSync(path.join(SRC, '..', 'next.config.ts'), 'utf8');
  const env = config.slice(config.indexOf('env: {'), config.indexOf('}', config.indexOf('env: {')));
  assert.match(env, /NEXT_PUBLIC_ANALYTICS_DASHBOARD_URL: process\.env\.NEXT_PUBLIC_ANALYTICS_DASHBOARD_URL \?\? "",/);
});

test('/privacy, all three set: the analytics section links the public dashboard', () => {
  const html = markup(createElement(PrivacyStatement, { analytics: resolveAnalytics(ALL_THREE) }));
  const at = html.indexOf('data-statement="analytics-dashboard"');
  assert.ok(at !== -1, 'the dashboard line renders');
  assert.ok(at > html.indexOf('<section id="analytics"'), 'inside the analytics section');
  const line = html.slice(at, html.indexOf('</p>', at));
  assert.match(line, /are public/);
  assert.match(line, /href="https:\/\/plausible\.io\/example\.org"[^>]*>plausible\.io\/example\.org<\/a>/);
  assert.equal((html.match(/plausible\.io\/example\.org"/g) ?? []).length, 1, 'linked once');
});

test('/privacy, the tag set without a dashboard address: no dashboard line', () => {
  const html = markup(createElement(PrivacyStatement, { analytics: resolveAnalytics({ [SERVICE]: 'plausible', [ID]: TEST_ID }) }));
  assert.match(html, /<section id="analytics"/);
  assert.doesNotMatch(html, /analytics-dashboard/);
  assert.doesNotMatch(html, /example\.org"/);
});

test('/privacy, decoy: the dashboard variable alone renders no link and no section', () => {
  for (const env of [{ [DASHBOARD]: TEST_DASHBOARD }, { [SERVICE]: 'plausible', [DASHBOARD]: TEST_DASHBOARD }]) {
    const html = markup(createElement(PrivacyStatement, { analytics: resolveAnalytics(env) }));
    assert.doesNotMatch(html, /plausible/i, JSON.stringify(env));
    assert.doesNotMatch(html, /analytics-dashboard/);
  }
  const http = markup(createElement(PrivacyStatement, { analytics: resolveAnalytics({ ...ALL_THREE, [DASHBOARD]: 'http://plausible.io/example.org' }) }));
  assert.match(http, /<section id="analytics"/);
  assert.doesNotMatch(http, /analytics-dashboard/);
});

// --- Verifying locally (the owner's request; the seat's ruling on #85, 7168511887)
//
// One line under "When you verify a record": the command-line tool verifies a
// record from a file and makes no network request. Both facts are the CLI
// README's, read here so the page's line cannot outlive them.

const { CLI_URL } = await import('@/components/PrivacyStatement');

test('/privacy says the command-line tool verifies from a file with no network request, in every analytics state', () => {
  const readme = fs.readFileSync(path.join(SRC, '..', '..', '..', 'packages', 'cli', 'README.md'), 'utf8');
  assert.match(readme, /makes no\s+network request/);
  assert.match(readme, /typedstandards verify --input <file\|->/);
  assert.equal(CLI_URL, 'https://github.com/npstorey/typedstandards/tree/main/packages/cli');

  for (const env of [{}, { [SERVICE]: 'plausible', [ID]: TEST_ID }, ALL_THREE]) {
    const html = markup(createElement(PrivacyStatement, { analytics: resolveAnalytics(env) }));
    const at = html.indexOf('data-statement="verify-locally"');
    assert.ok(at !== -1, JSON.stringify(env));
    assert.ok(at > html.indexOf('<section id="verify"') && at < html.indexOf('<section id="storage"'), 'under "When you verify a record"');
    const line = html.slice(at, html.indexOf('</p>', at));
    assert.match(line, /href="https:\/\/github\.com\/npstorey\/typedstandards\/tree\/main\/packages\/cli"[^>]*>command-line tool<\/a>/);
    assert.match(line, /reads it from a file\s+and makes no network request\./);
  }
});

// --- AN15: the gate and the loader fail closed (typedstandards#188) -------------------
//
// Without the page's choice script, or when reading the choice fails, nothing loads and
// nothing is sent. Each page below lacks a reading the gate and the loader can act on.

const FAILED_READS: [string, unknown][] = [
  ['no page script', undefined],
  ['a page script with no read', {}],
  ['a read that is not a function', { read: 5 }],
  [
    'a read that throws',
    {
      read: () => {
        throw new Error('storage failure');
      },
    },
  ],
  ['a read that returns null', { read: () => null }],
  ['a read that returns a string', { read: () => 'on' }],
  ['usable not a boolean', { read: () => ({ usable: 'true', hidden: false, off: false }) }],
  ['usable missing', { read: () => ({ hidden: false, off: false }) }],
  ['off not a boolean', { read: () => ({ usable: true, hidden: false, off: 0 }) }],
  ['off missing', { read: () => ({ usable: true, hidden: false }) }],
];

test('AN15: when reading the choice fails in any way, the loader inserts nothing', () => {
  for (const [label, api] of FAILED_READS) {
    assert.deepEqual(runLoader(TEST_CONFIG, api), [], label);
    assert.deepEqual(runLoader(TEST_CONFIG, api, 3), [], `${label}: not even when asked to load again`);
  }
});

test('AN15: when reading the choice fails in any way, the gate drops a pageview and a named event', () => {
  for (const [label, api] of FAILED_READS) {
    const transform = gatedTransform(api);
    for (const event of [
      pageview(`${SITE}/`),
      { n: 'Outbound Link: Click', v: 1, u: `${SITE}/examples`, d: 'typedstandards.org', r: null, p: { url: 'https://example.org/' } },
    ]) {
      assert.equal(transform(structuredClone(event)), null, `${label}: ${JSON.stringify(event)}`);
    }
  }
});

test('AN15: with an Allow kept, the loader inserts the script once and the gate hands the event to the redaction', () => {
  const script = { id: 'plausible-script', async: true, src: `https://plausible.io/js/${TEST_ID}.js` };
  assert.deepEqual(runLoader(TEST_CONFIG, onApi, 3), [script]);
  const transform = gatedTransform(onApi);
  const redaction = vm.runInNewContext(`(${PLAUSIBLE_REDACT})`, { URL }) as Transform;
  for (const event of [pageview(`${SITE}/badge`), pageview(`${SITE}/verify/${HASH}`, `${SITE}/verify?hash=${HASH}`)]) {
    assert.deepEqual(transform(structuredClone(event)), redaction(structuredClone(event)), JSON.stringify(event));
  }
});
