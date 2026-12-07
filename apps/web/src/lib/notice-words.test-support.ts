// Test support, not a test: the 25 statements the analytics box and /privacy serve
// from the notice phase of TS-INDEX (typedstandards#188), copied from the ruled words
// file entry by entry (the owner ruled N1 to N7 A, then the words check's card C1 B, C2 B
// and C3 to C8 A): each id's text, the conditions it
// is shown under, and its links. `servedAs` is the `data-statement` value each is
// served under (ids 1a): an entry that replaces one statement keeps that statement's
// value; every other entry is served under its own id. A name in braces is a variable,
// filled where the statement is served. `notice-words.test.ts` checks every served
// word against this map, by id. `usage-counts-differ` is `/usage`'s, in
// `usage-words.test-support.ts`.

import type { Conditions, Link } from './usage-words.test-support.ts';

export interface NoticeLink extends Link {
  /** When the link is the one shown, where an entry has more than one. */
  when?: string;
}
export interface NoticeWord {
  text: string;
  conditions: Conditions;
  links?: NoticeLink[];
  servedAs: string;
}

export const NOTICE_WORDS: Record<string, NoticeWord> = {
  'notice-heading': {
    text: 'Site analytics',
    conditions: { count: 'any', analytics: 'on', dashboard: 'any', state: 'every state of the box' },
    servedAs: 'notice-heading',
  },
  'notice-question': {
    text: 'May your browser send the address of each page you visit on this site to {service}, an analytics service that counts visits?',
    conditions: { count: 'any', analytics: 'on', dashboard: 'any', state: 'before an answer' },
    servedAs: 'notice-question',
  },
  'notice-verify-line-asked': {
    text: 'If you allow analytics, a verify page\'s address is sent without what you verify.',
    conditions: { count: 'any', analytics: 'on', dashboard: 'any', state: 'before an answer, after the question' },
    servedAs: 'notice-verify-line-asked',
  },
  'notice-way-back': {
    text: 'You can change your answer on the privacy page.',
    conditions: { count: 'any', analytics: 'on', dashboard: 'any', state: 'before an answer, before the buttons' },
    servedAs: 'notice-way-back',
  },
  'notice-allow': {
    text: 'Allow analytics',
    conditions: { count: 'any', analytics: 'on', dashboard: 'any', state: 'before an answer' },
    servedAs: 'notice-allow',
  },
  'notice-dont-allow': {
    text: 'Don\'t allow analytics',
    conditions: { count: 'any', analytics: 'on', dashboard: 'any', state: 'before an answer' },
    servedAs: 'notice-dont-allow',
  },
  'notice-hide': {
    text: 'Hide this message',
    conditions: { count: 'any', analytics: 'on', dashboard: 'any', state: 'every state of the box' },
    servedAs: 'notice-hide',
  },
  'notice-hide-means': {
    text: 'If you hide this message or do not answer, nothing is sent to {service}.',
    conditions: { count: 'any', analytics: 'on', dashboard: 'any', state: 'before an answer, beside the hide' },
    servedAs: 'notice-hide-means',
  },
  'notice-privacy-link': {
    text: 'Full privacy page',
    conditions: { count: 'any', analytics: 'on', dashboard: 'any', state: 'every state of the box' },
    links: [
      { text: 'Full privacy page', href: '/privacy#analytics', when: 'every state of the box' },
    ],
    servedAs: 'notice-privacy-link',
  },
  'notice-allowed': {
    text: 'You chose “Allow analytics”. Your browser will send the address of each page you visit on this site to {service}.',
    conditions: { count: 'any', analytics: 'on', dashboard: 'any', state: 'after Allow, on the page where the answer was given, until the hide or the next page' },
    servedAs: 'notice-allowed',
  },
  'notice-verify-line-allowed': {
    text: 'A verify page\'s address is sent without what you verify.',
    conditions: { count: 'any', analytics: 'on', dashboard: 'any', state: 'after Allow, after the line that says so' },
    servedAs: 'notice-verify-line-allowed',
  },
  'notice-not-allowed': {
    text: 'You chose “Don\'t allow analytics”. Nothing is sent to {service}.',
    conditions: { count: 'any', analytics: 'on', dashboard: 'any', state: 'after Don\'t allow, on the page where the answer was given, until the hide or the next page' },
    servedAs: 'notice-not-allowed',
  },
  'notice-way-back-after': {
    text: 'You can change this on the privacy page.',
    conditions: { count: 'any', analytics: 'on', dashboard: 'any', state: 'after an answer' },
    servedAs: 'notice-way-back-after',
  },
  'privacy-analytics-refused': {
    text: 'This site counts visits with Plausible Analytics only where your browser can keep your answer about analytics. This browser does not keep this site\'s storage, so this site does not ask, analytics does not load here, and nothing is sent to Plausible.',
    conditions: { count: 'any', analytics: 'on', dashboard: 'any', state: 'the browser refuses this site\'s storage' },
    servedAs: 'analytics-refused',
  },
  'privacy-analytics-what': {
    text: 'This site counts visits with Plausible Analytics only if you allow it. If you allow analytics, your browser loads Plausible\'s script from plausible.io. For each page you view, the script sends Plausible the page\'s address, the address of the page that linked you to it, and how long you spent on the page and how far you scrolled.',
    conditions: { count: 'any', analytics: 'on', dashboard: 'any', state: 'unless the browser refuses this site\'s storage; shown without JavaScript too' },
    servedAs: 'analytics-what',
  },
  'privacy-analytics-objection': {
    text: 'To object, do not allow analytics. If you allowed it, you can change your answer below. You can also use an ad blocker or other content blocker that blocks plausible.io, or set the browser flag Plausible describes at plausible.io/docs/excluding-localstorage. If your browser does not load Plausible\'s script, nothing is sent to plausible.io.',
    conditions: { count: 'any', analytics: 'on', dashboard: 'any', state: 'the browser keeps this site\'s storage' },
    links: [
      { text: 'plausible.io/docs/excluding-localstorage', href: 'https://plausible.io/docs/excluding-localstorage', external: true },
    ],
    servedAs: 'analytics-objection',
  },
  'privacy-analytics-objection-refused': {
    text: 'In a browser that keeps this site\'s storage, this site asks before analytics loads, and you can change the answer on this page. You can also block plausible.io with an ad blocker or other content blocker.',
    conditions: { count: 'any', analytics: 'on', dashboard: 'any', state: 'the browser refuses this site\'s storage' },
    servedAs: 'analytics-objection-refused',
  },
  'privacy-choice-unanswered': {
    text: 'You have not answered, so nothing is sent to {service}.',
    conditions: { count: 'any', analytics: 'on', dashboard: 'any', state: 'the browser keeps this site\'s storage; no answer is kept' },
    servedAs: 'privacy-choice-unanswered',
  },
  'privacy-choice-allowed': {
    text: 'Analytics is allowed in this browser.',
    conditions: { count: 'any', analytics: 'on', dashboard: 'any', state: 'the browser keeps this site\'s storage; Allow is kept' },
    servedAs: 'privacy-choice-allowed',
  },
  'privacy-choice-not-allowed': {
    text: 'Analytics is not allowed in this browser. Nothing is sent to {service}.',
    conditions: { count: 'any', analytics: 'on', dashboard: 'any', state: 'the browser keeps this site\'s storage; Don\'t allow is kept' },
    servedAs: 'privacy-choice-not-allowed',
  },
  'privacy-choice-allow': {
    text: 'Allow analytics',
    conditions: { count: 'any', analytics: 'on', dashboard: 'any', state: 'the browser keeps this site\'s storage; no answer is kept, or Don\'t allow is kept' },
    servedAs: 'privacy-choice-allow',
  },
  'privacy-choice-dont-allow': {
    text: 'Don\'t allow analytics',
    conditions: { count: 'any', analytics: 'on', dashboard: 'any', state: 'the browser keeps this site\'s storage; no answer is kept, or Allow is kept (option B: only while Allow is kept)' },
    servedAs: 'privacy-choice-dont-allow',
  },
  'privacy-storage': {
    text: 'This site sets no cookies. It remembers whether you hid its message, and your answer about analytics if you gave one. It keeps both in your browser\'s storage for this site, under the name {key}, and uses them for six months.',
    conditions: { count: 'any', analytics: 'on', dashboard: 'any', state: 'the browser keeps this site\'s storage' },
    servedAs: 'storage',
  },
  'privacy-analytics-no-script': {
    text: 'Without JavaScript, this site cannot ask, so Plausible\'s script does not load and nothing is sent to plausible.io.',
    conditions: { count: 'any', analytics: 'on', dashboard: 'any', state: 'the choice script has not run on the page: without JavaScript, or where it fails to load or run' },
    servedAs: 'analytics-objection-no-storage',
  },
  'privacy-analytics-redaction': {
    text: 'Before anything is sent, the script removes what you verify. The address of a verify page is sent as /verify, or as /verify/[record] for a record\'s own page, with nothing after it. The address of the page that linked you is shortened the same way when it is a verify page on this site.',
    conditions: { count: 'any', analytics: 'on', dashboard: 'any', state: 'unless the browser refuses this site\'s storage' },
    servedAs: 'analytics-redaction',
  },
};
