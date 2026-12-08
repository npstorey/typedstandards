/**
 * The analytics notice on typedstandards.org, and the reader's answer (IMPL
 * TS-143, typedstandards#85; the asking box of Sprint TS-INDEX, typedstandards#188).
 *
 * THE RULINGS. K1 = B (hub #335, 7387848048): the box asks, with "Allow
 * analytics" and "Don't allow analytics", and nothing reaches the service before
 * Allow. ND-2 A: fixed at the lower left, unless a control is under it in the
 * reader's window, then in the flow at the top of `<main>`; a focused control is
 * never under it. ND-X-2 A: a hide control at every state. ND-M-2 B: the hide
 * and the answer are kept six months, in the browser's own storage, never a
 * cookie. ND-H-2 A: per host. N6 = A: what the telling box kept reads as nothing
 * kept, so each such reader is asked once.
 *
 * THE WORDS are the owner's ruled words for the notice phase, by the id of each
 * entry (typedstandards#188; `notice-words.test-support.ts` holds the map the
 * tests read).
 *
 * THE BROWSER SCRIPT (`ANALYTICS_CHOICE_SCRIPT`) is the one implementation of
 * the memory and the place. The layout renders it after the page and before
 * the tag, so it runs before the page is interactive: it reads what this
 * browser kept, decides whether the notice shows and where, and sets that as
 * attributes on `<html>`, which `globals.css` reads. It leaves its functions
 * at `window.__typedstandardsAnalytics`, which the notice's buttons, the
 * privacy page's control, the tag's loader and its send gate call. It is kept
 * as source text so `analytics-notice.test.ts` runs the bytes the browser runs.
 */

import type { AnalyticsConfig, AnalyticsService } from './analytics.ts';

/** The browser-storage key that holds the hide and the answer (the storage statement names it). */
export const ANALYTICS_MEMORY_KEY = 'typedstandards-analytics';

/** How long the hide and the answer are each kept (ND-M-2 B). */
export const MEMORY_MONTHS = 6;

/**
 * The marker the asking box writes beside what it keeps. The telling box never
 * wrote a `form` field, so a value without this marker is the telling box's.
 */
export const MEMORY_FORM = 'asks';

/** Where the browser script leaves its functions. */
export const ANALYTICS_API = '__typedstandardsAnalytics';

/** The holder each service's words name (criterion N3: the service, not a fixed string). */
const HOLDERS: Record<AnalyticsService, string> = { plausible: 'Plausible' };

export function holderOf(config: Pick<AnalyticsConfig, 'service'>): string {
  return HOLDERS[config.service];
}

/** The box's words, by the id of each ruled entry (`{service}` is `holder`). */
export function noticeWords(holder: string) {
  return {
    'notice-heading': 'Site analytics',
    'notice-question': `May your browser send the address of each page you visit on this site to ${holder}, an analytics service that counts visits?`,
    'notice-verify-line-asked': "If you allow analytics, a verify page's address is sent without what you verify.",
    'notice-way-back': 'You can change your answer on the privacy page.',
    'notice-allow': 'Allow analytics',
    'notice-dont-allow': "Don't allow analytics",
    'notice-hide': 'Hide this message',
    'notice-hide-means': `If you hide this message or do not answer, nothing is sent to ${holder}.`,
    'notice-privacy-link': 'Full privacy page',
    'notice-allowed': `You chose “Allow analytics”. Your browser will send the address of each page you visit on this site to ${holder}.`,
    'notice-verify-line-allowed': "A verify page's address is sent without what you verify.",
    'notice-not-allowed': `You chose “Don't allow analytics”. Nothing is sent to ${holder}.`,
    'notice-way-back-after': 'You can change this on the privacy page.',
  };
}

/** The privacy page's control: the way back, by the id of each ruled entry. */
export function choiceWords(holder: string) {
  return {
    'privacy-choice-unanswered': `You have not answered, so nothing is sent to ${holder}.`,
    'privacy-choice-allowed': 'Analytics is allowed in this browser.',
    'privacy-choice-not-allowed': `Analytics is not allowed in this browser. Nothing is sent to ${holder}.`,
    'privacy-choice-allow': 'Allow analytics',
    'privacy-choice-dont-allow': "Don't allow analytics",
  };
}

/**
 * THE PLACE RULE, as JavaScript: "fixed" unless a control's box overlaps the
 * notice's box by more than nothing in both directions, else "flow". Boxes are
 * at the top of the page (the first screen); an edge that only touches is not
 * under.
 */
export const NOTICE_PLACE_RULE =
  'function(box,controls){for(var i=0;i!==controls.length;i++){var c=controls[i];' +
  'if(Math.min(c.right,box.right)-Math.max(c.left,box.left)>0&&' +
  'Math.min(c.bottom,box.bottom)-Math.max(c.top,box.top)>0)return"flow"}return"fixed"}';

/** What counts as a control a reader must use: anything that can take keyboard focus. */
const FOCUSABLE = 'a[href],button,input,select,textarea,summary,[tabindex]:not([tabindex="-1"])';

/**
 * THE BROWSER SCRIPT. What it keeps, under `ANALYTICS_MEMORY_KEY`, as one JSON
 * object: `form`, the marker `MEMORY_FORM`; `hidden`, the time of the hide; and
 * one answer, `allow` or `deny`, the time of the answer. Times are ISO strings;
 * each item is read as kept for six calendar months from its own time. The
 * marker is never kept alone: when no hide and no answer is kept, the key is
 * removed. A value it does not recognise (no marker, as every value the
 * telling box wrote; both answers; not an object) reads as nothing kept, and
 * is removed at the read that finds it, as an expired item is. Nothing else is
 * kept, and no cookie is read or set. Storage the browser refuses (a probe
 * write throws) is read as nothing kept, `usable: false`
 * (`data-analytics-storage="none"`). Under the owner's B (the seat's ruling
 * 7245138073), analytics then does not load and nothing is sent, so the box is
 * not shown, and the privacy page says why.
 *
 * `read()` never throws. It reports `{usable, hidden, off}`. Where storage is
 * kept, `off` is `true` until an Allow is kept; where storage is refused it
 * reports `{usable: false, hidden: false, off: false}`. The tag's loader and
 * send gate proceed only on `usable: true` and `off: false`. `answer()` reports
 * "none", "allow" or "deny".
 *
 * The attributes it sets on `<html>`:
 *   data-analytics-state    "on" (Allow kept, or storage refused) | "off"
 *   data-analytics-storage  "kept" | "none"
 *   data-analytics-answer   "none" | "allow" | "deny"
 *   data-analytics-notice   "measure" (while its box is read) | "show" | "none"
 *   data-analytics-place    "fixed" | "flow"
 *   --analytics-notice-h    the notice's height, for the foot margin
 *
 * The functions it leaves: `read()`, `answer()`, `place()` (run once here, and
 * by the notice on a navigation that opens a new page: the box shows while no
 * hide and no answer is kept), `hide()`, `on()` (Allow: it keeps the Allow and
 * loads the tag at once, through the loader `AnalyticsTags` renders) and
 * `off()` (Don't allow: once the answer is kept, it stops the page in view
 * through the loader's stop, IMPL TS-143b; the answer stays kept if that stop
 * fails). After an answer the box stays on that page with its after-answer
 * body until the hide or the next page.
 *
 * WHEN AN ALLOW STOPS BEING LIVE. Once an Allow stops being live, nothing more
 * is sent from any page, the page in view included: a page that was allowed
 * reads what is kept again, and calls the loader's stop once the Allow is no
 * longer live. It reads it at the Allow's lapse (a timer, kept within the
 * largest delay a browser's `setTimeout` keeps, 2147483647 ms, and set again
 * until the lapse); at each hide, blur, unload, back or forward, and click (in
 * the capture phase), through listeners this script sets before the tag's
 * script loads, so they run before the vendor's own; and at each
 * `history.pushState` and `history.replaceState`, which this script wraps
 * before the tag's script loads, so a navigation the page's own code starts
 * reads it first (the vendor's wrapper, set later, calls through before it
 * counts the new page). So it covers the lapse, a Don't allow in another tab,
 * and this site's storage cleared in this tab. Where storage is refused it
 * asks nothing of the stop: nothing loads there.
 *
 * ANOTHER PAGE'S ANSWER. When another tab of this site changes what is kept
 * (the browser's `storage` event), the attributes are read again; if the
 * latest hide or answer kept is not the one this page gave, its box hides, so
 * the after-answer line shows only on the page of the latest press. A page
 * restored from the back-forward cache reads what is kept again and is placed
 * again. A page loads nothing because of another page's Allow.
 */
export const ANALYTICS_CHOICE_SCRIPT =
  '(function(){' +
  `var KEY=${JSON.stringify(ANALYTICS_MEMORY_KEY)},MONTHS=${MEMORY_MONTHS},FORM=${JSON.stringify(MEMORY_FORM)},root=document.documentElement;` +
  `var FOCUSABLE=${JSON.stringify(FOCUSABLE)};` +
  `var rule=${NOTICE_PLACE_RULE};` +
  'function store(){try{var s=window.localStorage,p=KEY+"-probe";s.setItem(p,"1");s.removeItem(p);return s}catch(e){return null}}' +
  'function live(at,now){if(typeof at!=="string")return false;var d=new Date(at);if(isNaN(d.getTime()))return false;' +
  'd.setUTCMonth(d.getUTCMonth()+MONTHS);return d.getTime()>now}' +
  'function load(s){var raw=null,v=null;try{raw=s.getItem(KEY);v=JSON.parse(raw||"null")}catch(e){v=null}' +
  'if(!v||typeof v!=="object"||Array.isArray(v)||v.form!==FORM||(v.allow!==undefined&&v.deny!==undefined))v={};' +
  'return{raw:raw,v:v}}' +
  'function text(c){if(!c.hidden&&!c.allow&&!c.deny)return null;var kept={form:FORM};if(c.hidden)kept.hidden=c.hidden;' +
  'if(c.allow)kept.allow=c.allow;else if(c.deny)kept.deny=c.deny;return JSON.stringify(kept)}' +
  'function save(s,c){var t=text(c);if(t===c.raw)return true;' +
  'try{if(t===null)s.removeItem(KEY);else s.setItem(KEY,t);return true}catch(e){return false}}' +
  'function current(s){var l=load(s),v=l.v,now=Date.now();' +
  'return{hidden:live(v.hidden,now)?v.hidden:null,allow:live(v.allow,now)?v.allow:null,deny:live(v.deny,now)?v.deny:null,raw:l.raw}}' +
  'function memory(){try{var s=store();if(!s)return null;var c=current(s);save(s,c);return c}catch(e){return null}}' +
  'function read(){var c=memory();if(!c)return{usable:false,hidden:false,off:false};return{usable:true,hidden:!!c.hidden,off:!c.allow}}' +
  'function answer(){var c=memory();return c&&c.allow?"allow":c&&c.deny?"deny":"none"}' +
  'function stamp(){return new Date(Date.now()).toISOString()}' +
  'function keep(field){var s=store();if(!s)return false;try{var c=current(s);' +
  'if(field==="hidden")c.hidden=stamp();else{c.allow=field==="allow"?stamp():null;c.deny=field==="deny"?stamp():null}' +
  'return save(s,c)}catch(e){return false}}' +
  'function state(){var m=read(),a=answer();root.setAttribute("data-analytics-state",m.off?"off":"on");' +
  'root.setAttribute("data-analytics-storage",m.usable?"kept":"none");root.setAttribute("data-analytics-answer",a);' +
  'return{usable:m.usable,hidden:m.hidden,answer:a}}' +
  'function notice(){return document.getElementById("analytics-notice")}' +
  'function size(n){var b=n.getBoundingClientRect();root.style.setProperty("--analytics-notice-h",b.height+"px");return b}' +
  'function place(){var m=state(),n=notice();if(!n)return;' +
  'if(!m.usable||m.hidden||m.answer!=="none"){root.setAttribute("data-analytics-notice","none");return}' +
  'root.setAttribute("data-analytics-notice","measure");var b=size(n),y=window.scrollY||0,controls=[],all=document.querySelectorAll(FOCUSABLE);' +
  'for(var i=0;i!==all.length;i++){var el=all[i];if(n.contains(el))continue;var r=el.getBoundingClientRect();' +
  'if(!r.width&&!r.height)continue;controls.push({left:r.left,right:r.right,top:r.top+y,bottom:r.bottom+y})}' +
  'root.setAttribute("data-analytics-place",rule({left:b.left,right:b.right,top:b.top,bottom:b.bottom},controls));' +
  'root.setAttribute("data-analytics-notice","show")}' +
  'var mine=null,timer=null;' +
  'function latest(c){var l=c.hidden||null;if(c.allow&&(l===null||c.allow>l))l=c.allow;if(c.deny&&(l===null||c.deny>l))l=c.deny;return l}' +
  'function kept(){var s=store();if(!s)return null;try{return latest(current(s))}catch(e){return null}}' +
  'function stop(){try{if(typeof window.__typedstandardsAnalyticsStop==="function")window.__typedstandardsAnalyticsStop()}catch(e){}}' +
  'function arm(){if(typeof window.setTimeout!=="function")return;' +
  'if(timer!==null&&typeof window.clearTimeout==="function")window.clearTimeout(timer);timer=null;' +
  'var s=store();if(!s)return;var c=null;try{c=current(s)}catch(e){return}if(!c.allow)return;' +
  'var d=new Date(c.allow);d.setUTCMonth(d.getUTCMonth()+MONTHS);var wait=d.getTime()-Date.now()+1;' +
  'timer=window.setTimeout(function(){timer=null;recheck(false)},wait>2147483647?2147483647:wait>0?wait:0)}' +
  'function recheck(other){var was=root.getAttribute("data-analytics-state"),m=state();' +
  'if(was==="on"&&m.usable&&m.answer!=="allow")stop();' +
  'if(other){var l=kept();if(l!==null&&l!==mine)root.setAttribute("data-analytics-notice","none")}' +
  'arm()}' +
  `window[${JSON.stringify(ANALYTICS_API)}]={read:read,answer:answer,place:place,` +
  'hide:function(){var ok=keep("hidden");root.setAttribute("data-analytics-notice","none");return ok},' +
  'off:function(){if(!keep("deny"))return false;mine=kept();state();var n=notice();' +
  'if(n&&root.getAttribute("data-analytics-notice")==="show")size(n);' +
  'stop();arm();return true},' +
  'on:function(){if(!keep("allow"))return false;mine=kept();state();var n=notice();' +
  'if(n&&root.getAttribute("data-analytics-notice")==="show")size(n);' +
  'if(typeof window.__typedstandardsAnalyticsLoad==="function")window.__typedstandardsAnalyticsLoad();arm();return true}};' +
  'function watch(){recheck(false)}' +
  'if(typeof document.addEventListener==="function")document.addEventListener("visibilitychange",watch);' +
  'if(typeof window.addEventListener==="function"){' +
  'window.addEventListener("blur",watch);window.addEventListener("pagehide",watch);' +
  'window.addEventListener("popstate",watch);window.addEventListener("click",watch,true);' +
  'window.addEventListener("pageshow",function(e){if(e&&e.persisted){recheck(false);place()}});' +
  'window.addEventListener("storage",function(e){if(e&&e.key!==KEY&&e.key!==null)return;recheck(true)})}' +
  'var h=window.history;if(h&&typeof h.pushState==="function"&&typeof h.replaceState==="function"){' +
  'var push=h.pushState,swap=h.replaceState;' +
  'h.pushState=function(){watch();return push.apply(this,arguments)};' +
  'h.replaceState=function(){watch();return swap.apply(this,arguments)}}' +
  'place();arm()})()';
