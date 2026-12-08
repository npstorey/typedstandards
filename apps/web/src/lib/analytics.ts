/**
 * Page analytics: whether the site renders Plausible's tag, and what that tag
 * sends (typedstandards#85).
 *
 * TWO VARIABLES, BOTH READ AT BUILD. `NEXT_PUBLIC_ANALYTICS_SERVICE` names the
 * service and `NEXT_PUBLIC_ANALYTICS_ID` the site's id with it, the same two
 * names the reference application reads. Neither set: no tag, so no reader's
 * browser is asked to contact any analytics service. Nothing here reads the
 * environment: `site-analytics.ts` reads each name literally and passes them
 * to `resolveAnalytics`, and `next.config.ts` lists both under `env`, so
 * `next build` replaces each with its value in server code as well as browser
 * code. Without that, Next 16's server build keeps `process.env.NEXT_PUBLIC_…`
 * as a read at render time, and the dynamic `/verify` routes would decide per
 * request while prerendered pages, `/privacy` among them, keep the build's
 * values (measured, typedstandards#85).
 *
 * THE RULE, the reference application's (civic-ai-tools-website
 * `src/lib/analytics-config.ts` at 407b68c) without its prior-era variable,
 * which this site never had:
 *   - empty, or whitespace alone, counts as absent;
 *   - both present and the service known: that service with that id;
 *   - anything else (an unknown service, or one of the pair without the
 *     other) renders nothing.
 * `plausible` is the only service. Its id is the per-site script key the
 * vendor's site settings show (`pa-` followed by an id), which names the
 * script file.
 *
 * A THIRD, OPTIONAL VARIABLE. `NEXT_PUBLIC_ANALYTICS_DASHBOARD_URL` is the
 * address of the service's public dashboard for this site (ruling D7: the
 * dashboard is linked from the privacy page; the seat's amendment on #85,
 * 7146352815). It is read at build like the other two, rides on the tag's
 * config, and so exists only when the tag renders: set alone, it renders
 * nothing. An absolute `https:` address is kept; any other value is dropped,
 * so the page links nowhere it cannot name.
 *
 * WHAT THE TAG IS. The vendor's own snippet, read 2026-11-24 from the vendor's
 * open-source repository (plausible/analytics
 * `lib/plausible_web/live/installation/instructions.ex:178-183` at 0855e286):
 * an `async` script from `https://plausible.io/js/<id>.js`, and an inline
 * initializer whose first line is the vendor's, unchanged. Its second line
 * passes `transformRequest` to `plausible.init`, below. Since IMPL TS-143 the
 * `async` script is inserted by `plausibleLoader`, unless the reader turned
 * analytics off, and `transformRequest` is `PLAUSIBLE_GATE` around the
 * redaction.
 */

export const ANALYTICS_SERVICES = ['plausible'] as const;
export type AnalyticsService = (typeof ANALYTICS_SERVICES)[number];

export interface AnalyticsEnv {
  NEXT_PUBLIC_ANALYTICS_SERVICE?: string;
  NEXT_PUBLIC_ANALYTICS_ID?: string;
  NEXT_PUBLIC_ANALYTICS_DASHBOARD_URL?: string;
}

export interface AnalyticsConfig {
  service: AnalyticsService;
  id: string;
  /** The service's public dashboard for this site, when one is set. */
  dashboardUrl?: string;
}

/** A set value, trimmed; `null` for unset, empty, or whitespace alone. */
function present(raw: string | undefined): string | null {
  if (typeof raw !== 'string') return null;
  const value = raw.trim();
  return value === '' ? null : value;
}

function isService(value: string): value is AnalyticsService {
  return (ANALYTICS_SERVICES as readonly string[]).includes(value);
}

/** An absolute `https:` address, normalized; `null` for anything else. */
function httpsAddress(raw: string | null): string | null {
  if (raw === null) return null;
  try {
    const url = new URL(raw);
    return url.protocol === 'https:' ? url.href : null;
  } catch {
    return null;
  }
}

export function resolveAnalytics(env: AnalyticsEnv): AnalyticsConfig | null {
  const service = present(env.NEXT_PUBLIC_ANALYTICS_SERVICE);
  const id = present(env.NEXT_PUBLIC_ANALYTICS_ID);
  if (service === null || id === null || !isService(service)) return null;
  const dashboardUrl = httpsAddress(present(env.NEXT_PUBLIC_ANALYTICS_DASHBOARD_URL));
  return dashboardUrl === null ? { service, id } : { service, id, dashboardUrl };
}

/** A dashboard address as a reader reads it: host and path, no scheme, query or trailing slash. */
export function dashboardLabel(dashboardUrl: string): string {
  const url = new URL(dashboardUrl);
  return url.host + url.pathname.replace(/\/+$/, '');
}

/** The vendor's script, for a site's script key. */
export function plausibleScriptSrc(id: string): string {
  return `https://plausible.io/js/${id}.js`;
}

/** The first line of the vendor's initializer, byte for byte. */
export const PLAUSIBLE_QUEUE =
  'window.plausible=window.plausible||function(){(plausible.q=plausible.q||[]).push(arguments)},plausible.init=plausible.init||function(i){plausible.o=i||{}};';

/**
 * THE REDACTION, as the JavaScript the browser runs: the `transformRequest`
 * function the initializer hands to `plausible.init`. It is kept as source
 * text, not as a TypeScript function, so the bytes the page renders are the
 * bytes `analytics.test.ts` runs: the test evaluates `PLAUSIBLE_INIT` itself
 * and drives the function it passes.
 *
 * WHERE IT RUNS (plausible/analytics `tracker/src/track.js:86-163` at
 * 0855e286). The script builds each event's payload, with the page address in
 * `u` (`location.href`), the referrer in `r` (`document.referrer`) and any
 * properties in `p`, calls `transformRequest` on it, sends what it returns,
 * and sends nothing when it returns a falsy value. Every pageview and every
 * other event goes through it, the first pageview included: the vendor's
 * script tracks that pageview inside `init`, which receives these options
 * whether the inline line or the script runs first (`tracker/src/plausible.js`).
 * Engagement events carry the pageview's `u` and `p` as this function
 * returned them (`tracker/src/engagement.js:34-38, 67-75`).
 *
 * WHAT IT DOES. It reads nothing but the payload.
 *   - A verify address is one whose path is `/verify`, or begins `/verify/`,
 *     in any letter case. Its path becomes `/verify`, or `/verify/[record]`
 *     when anything follows `/verify/`, and its query and fragment are dropped:
 *     `?url=`, `?hash=` and `&host=` carry what a reader verifies (the
 *     `/verify` page), and the path carries the identifier and its host (the
 *     `/verify/[...target]` page, `parseVerifyTarget`). No other page of this
 *     site reads its address.
 *   - The page address `u`, when it is a verify address, is redacted so.
 *   - The referrer `r`, when it has the page's own host (either scheme) and is
 *     a verify address, is redacted so. A referrer from any other host, and a
 *     same-host referrer that is not a verify address, is left as it is.
 *   - An event sent from a verify page carries no properties: the vendor's
 *     outbound-link and file-download events put the link's address in
 *     `p.url` (`tracker/src/custom-events.js:92-107`), and the initializer
 *     turns them off (`PLAUSIBLE_INIT`).
 *   - A page address that does not parse drops the event; a referrer that does
 *     not parse is dropped.
 * Every other payload field, and every other page's address, is left as the
 * vendor's script built it.
 */
export const PLAUSIBLE_REDACT =
  'function(payload){' +
  'function verifyPath(url){' +
  "var path=url.pathname.toLowerCase();" +
  "if(path==='/verify'||path==='/verify/')return '/verify';" +
  "if(path.indexOf('/verify/')===0)return '/verify/[record]';" +
  'return null}' +
  'var page;' +
  'try{page=new URL(payload.u)}catch(e){return null}' +
  'var pagePath=verifyPath(page);' +
  'if(pagePath!==null){payload.u=page.origin+pagePath;delete payload.p}' +
  'if(payload.r){' +
  'var ref;' +
  'try{ref=new URL(payload.r)}catch(e){payload.r=null;return payload}' +
  'if(ref.host===page.host){' +
  'var refPath=verifyPath(ref);' +
  'if(refPath!==null)payload.r=ref.origin+refPath}' +
  '}' +
  'return payload}';

/**
 * THE SEND GATE (IMPL TS-143). The `transformRequest` the initializer passes:
 * it asks the page's analytics script (`ANALYTICS_CHOICE_SCRIPT`,
 * `analytics-notice.ts`) at each event whether the reader turned analytics off
 * in this browser, or whether this browser refuses the site's storage (the
 * owner's B, 7245138073), and drops the event if so; otherwise it hands the
 * payload to `PLAUSIBLE_REDACT`, whose bytes are unchanged. So an off stops
 * every pageview and named event at once: on the page in view, and on a page
 * opened without a reload, where the vendor's script is already loaded. The
 * vendor's `engagement` events do not pass through it; the loader's stop, below,
 * ends them (IMPL TS-143b). Without the page's script, or when reading the
 * choice fails in any way (no `read`, a `read` that throws, or an answer whose
 * `usable` is not `true` or whose `off` is not `false`), every event is dropped.
 */
export const PLAUSIBLE_GATE =
  'function(payload){var a=window.__typedstandardsAnalytics,m=null;' +
  'try{m=a&&typeof a.read==="function"?a.read():null}catch(e){m=null}' +
  'if(!m||typeof m!=="object"||m.usable!==true||m.off!==false)return null;' +
  `return(${PLAUSIBLE_REDACT})(payload)}`;

/**
 * The inline initializer: the vendor's first line, then `plausible.init` with the gate,
 * and with the outbound-link, file-download and form-submission events off (C8).
 * A kind the service's settings turn on later, beyond these three, is sent
 * until the privacy page's words or this code catch up.
 */
export const PLAUSIBLE_INIT = `${PLAUSIBLE_QUEUE}\nplausible.init({transformRequest:${PLAUSIBLE_GATE},outboundLinks:false,fileDownloads:false,formSubmissions:false})`;

/**
 * The vendor's event endpoint: its script POSTs every event here, through the
 * global `fetch` (`o.endpoint` in the script typedstandards.org serves, v37;
 * planning `temp/ts143/evidence/prod/plausible-pa-v37.js` c00b8ee9…).
 */
export const PLAUSIBLE_ENDPOINT = 'https://plausible.io/api/event';

/**
 * THE LOADER (IMPL TS-143). The vendor's script, inserted by an inline script
 * in place of a static `<script async src>`, so that a reader who turned
 * analytics off is not sent to plausible.io from the next page they open
 * (S60[1]). It asks the page's analytics script whether the off is kept, or
 * whether this browser refuses the site's storage (B), and inserts the vendor's
 * script, `async`, once, unless either holds; it asks each time it is called,
 * so no caller can load the script while either holds. Without the page's
 * script, or when reading the choice fails in any way, it inserts nothing. It
 * leaves itself at `window.__typedstandardsAnalyticsLoad`, which the privacy
 * page's "Allow analytics" calls. The address is written as a JSON string with `<`
 * escaped, so no script key can close the element.
 *
 * THE STOP (IMPL TS-143b; the seat's ruling 7258719073, "the off should stop
 * the page in view as well"; premises 7264185848, read 7264226452). The
 * vendor's script sends its `engagement` events (time on the page, scroll
 * depth) without `transformRequest`, so the gate cannot drop them, and it
 * stops sending them on a page whose pageview the gate dropped. Measured on
 * v37, as typedstandards.org serves it: after the off, the page in view sent
 * one at each hide of the tab, and one as the next page opened without a
 * reload. So the off, once kept, calls this stop (at
 * `window.__typedstandardsAnalyticsStop`): it asks the vendor for one
 * pageview, which the gate drops. Asking first makes the vendor send the
 * page's engagement so far, through the global `fetch`, within the same call;
 * while that one call runs, `fetch` answers POSTs to `PLAUSIBLE_ENDPOINT` with
 * a 202 here, without sending them, and passes every other request to the
 * page's own `fetch`, which is put back when the call returns or throws. No
 * other script runs during the call, so no other request is ever answered
 * here, and no wrapper is left on the `fetch` the verifier uses. Before the
 * vendor's script has loaded, `plausible` is the vendor's queue: the pageview
 * waits there and is dropped by the gate when the script loads.
 */
export function plausibleLoader(id: string): string {
  return (
    `(function(){var src=${JSON.stringify(plausibleScriptSrc(id)).replace(/</g, '\\u003c')};` +
    'function load(){var a=window.__typedstandardsAnalytics,m=null;' +
    'try{m=a&&typeof a.read==="function"?a.read():null}catch(e){m=null}' +
    'if(!m||typeof m!=="object"||m.usable!==true||m.off!==false)return;' +
    'if(document.getElementById("plausible-script"))return;' +
    'var s=document.createElement("script");s.id="plausible-script";s.async=true;s.src=src;' +
    'document.head.appendChild(s)}' +
    `var end=${JSON.stringify(PLAUSIBLE_ENDPOINT)};` +
    'function stop(){var p=window.plausible,f=window.fetch;if(typeof p!=="function"||typeof f!=="function")return;' +
    'window.fetch=function(u,o){if(u===end&&o&&o.method==="POST")return Promise.resolve(new Response(null,{status:202}));' +
    'return f.apply(this,arguments)};' +
    'try{p("pageview")}finally{window.fetch=f}}' +
    'window.__typedstandardsAnalyticsLoad=load;window.__typedstandardsAnalyticsStop=stop;load()})()'
  );
}
