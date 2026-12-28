/**
 * The publisher index's check (typedstandards#188, phase T2 of TS-INDEX): the
 * listing rules of spec §8.15.4 and hub ADR-0040 §D, applied to each origin in
 * the declared-hosts file, on a pull request that changes the file and once a
 * day on production. It is the one writer of the index's tables
 * (`apps/web/publisher-index.sql`).
 *
 * THE RULES, in order; the first that fails gives the refusal it prints.
 *   - The file entry: an `https` origin in the §8.15.1 form, and nothing else
 *     (`buildHostNode`'s rule, `packages/produce-core/src/host.ts:165-176`, kept
 *     here because produce-core is not a run-time dependency of the site). An
 *     entry that carries a day is refused by its own rule.
 *   - 1. Its own origin: a public name by the count's own rule (`isPublicHost`),
 *     and not a listed shared domain or a name under one. Before any fetch.
 *   - 2. The fixed address: the declaration is fetched from
 *     `/.well-known/typed-host.json` on the entry's origin, and its
 *     `hostIdentifier` is that origin.
 *   - 3. The signature and the key: the key registry the declaration names is on
 *     that origin, over https, and is fetched from there; no §9.2 check rejects
 *     the declaration; check #5 reads its key `active` in that registry. A
 *     registry carried in the file is not read.
 *   - 4. Consent and a name: `listIn` names this index; `displayName` is present.
 *   - 5. A timestamp or a transparency-log entry is not required; one that is
 *     carried and does not verify offline refuses.
 *   - 6. Not withdrawn: check #10's status, read by verify-core's
 *     `verifyLifecycleChain` with the registry fetched from the declared URL. A
 *     withdrawn host is not listed; it is not a refusal. It is read once the
 *     signature verifies, before rule 3's key status, so a withdrawal holds
 *     whatever that key's status.
 *
 * WHAT IS FETCHED. For each origin, two addresses on that origin: the
 * declaration file, and the key registry it names. Nothing else: verify-core gets
 * a fetcher that sends no request. Each fetch is a GET over https that follows no
 * redirect, connects only to a public address however the address is written (a
 * name is resolved by the connection's own resolver, which checks every address
 * it returns, so the address checked is the one the connection uses; a host
 * written as an address is checked as written), and is bounded by
 * `FETCH_TIMEOUT_MS` and `FETCH_MAX_BYTES`. This holds for every caller of
 * `fetchPublic`, rule 1 or not.
 */

import https from 'node:https';
import dns from 'node:dns';
import net from 'node:net';
import { createHash, timingSafeEqual } from 'node:crypto';
import { parseStrictJson, rejectingChecks, validateRegistry, type RejectingCheck, type TrustRegistry } from '@typedstandards/verify-core';
import { buildVerifyInput, decodeRecordBytes, resolveCarriedLifecycle, runVerify, type Commitment } from './verify-flow.ts';
import { isPublicHost, utcDay } from './lookup-count.ts';
import {
  DECLARATION_PATH,
  FIRST_DAY_SQL,
  INDEX_ORIGIN,
  SHARED_DOMAINS,
  STORED_MONTHS_SQL,
  USAGE_MIN_WEBSITES,
  daysBefore,
  hostOfOrigin,
  type CheckResult,
} from './publisher-index.ts';

// --- The refusals ---------------------------------------------------------------------

/**
 * Each refusal's statement, as ruled (W0-17), with its variables in braces.
 * `refuse-non-public` is the seat's edit (7319153162, item 2).
 * `refuse-registry-not-fetched` is not in the words file: the seat proposed it
 * (anchor comment 7395941479), and the owner ruled it on 2026-12-04 (7396323419).
 * `refuse-registry-not-named` is not in the words file either: the seat proposed
 * it (7397224603), and the owner ruled it on 2026-12-04 (7397615461).
 */
export const REFUSALS = {
  'refuse-signature':
    'The declaration\'s signature does not verify. Sign the declaration again, build your declaration file from it, and serve that file exactly as the command-line tool wrote it.',
  'refuse-key-inactive':
    'The key that signed the declaration is not active in the key registry your website serves. A new key must first be added to the registry as active; a declaration signed with a deprecated or revoked key is refused. Sign the declaration with a key the registry lists as active, then build your declaration file from it and serve that file.',
  'refuse-identity-mismatch':
    'The declaration names {declared-origin} as its origin, but it was fetched from {fetched-origin}. A declaration must name the origin it is served from. Correct the origin in the declaration and sign it again. Build your declaration file from it, naming the key registry on that origin, and serve that file from that origin.',
  'refuse-registry-other-origin':
    "The declaration's key registry is at {registry-origin}, not on the declared origin. The declaration and the key registry must share one origin. Serve the key registry from {declared-origin}, and build your declaration file again naming that address.",
  'refuse-index-not-named':
    'The declaration does not name this index, {index-name}. A website is listed only when its own signed declaration asks for this index by name. Add the name to the declaration, sign it again, build your declaration file from it, and serve that file.',
  'refuse-non-public':
    '{host} is not a public website name: it is a numeric address, a single-label name, or a reserved or local name. Declare an origin on a public domain name that you control. Sign a declaration for that origin, build your declaration file naming the key registry there, and serve both from that origin.',
  'refuse-shared-website':
    "{host} is on a website shared with other accounts or projects ({shared-suffix}). Lookups are counted by website, so its count would mix in the records of every other website served under it. The index does not list such a website. Give yours a custom domain or subdomain, and write and sign a declaration for that origin. Build your declaration file naming the key registry there, and serve both from it. Only records served from it are counted under it. A copy of the host template that kept its account address needs a custom subdomain; the template's README gives the steps.",
  'refuse-no-display-name':
    "The declaration gives no display name. The index shows the name a website writes for itself, not the signer's name in the record's envelope. Add a display name to the declaration, sign it again, build your declaration file from it, and serve that file.",
  'refuse-timestamp-or-log':
    'The declaration carries a timestamp or a transparency-log entry that fails its own check. Neither is required. Build your declaration file again with the command-line tool, which adds neither, and serve that file, or serve one whose timestamp or log entry verifies.',
  'refuse-entry-has-day':
    'The entry for {host} in the declared-hosts file carries a date. An entry is the website\'s origin and nothing else: typedstandards.org sets the listed day itself, at its first check that passes after the merge. Remove the date.',
  'refuse-not-fetched':
    'No declaration could be fetched from {declaration-address}. Serve your declaration file at that address, then run the check again.',
  'refuse-entry-not-origin':
    'The entry {entry} is not an https origin. Write https:// and the domain name in lower case, with no path and no / at the end, as in https://<your-host>. Write an internationalized name in its ASCII form. Add a port only if it is not 443.',
  'refuse-registry-not-fetched':
    'No key registry could be fetched from {registry-address}. Serve your key registry at that address, then run the check again.',
  'refuse-registry-not-named':
    'The declaration file names no key registry. Build your declaration file again naming the key registry on {declared-origin}, and serve that file.',
} as const;

export type RefusalId = keyof typeof REFUSALS;

export interface Refusal {
  id: RefusalId;
  text: string;
}

function refuse(id: RefusalId, vars: Record<string, string> = {}): Refusal {
  const text = REFUSALS[id].replace(/\{([a-z-]+)\}/g, (whole, name: string) => (name in vars ? vars[name] : whole));
  return { id, text };
}

// --- The file entry and rule 1 ---------------------------------------------------------

/** `buildHostNode`'s origin rule (produce-core `host.ts:165-176`): whether `value` is an `https` origin in the §8.15.1 form. */
export function isOriginForm(value: string): boolean {
  if (!value.startsWith('https://')) return false;
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return false;
  }
  return url.protocol === 'https:' && url.origin === value;
}

const DAY_IN_ENTRY = /\d{4}-\d{2}-\d{2}/;

/** The host an entry names, as written: what follows `https://` up to a path, port, space or end. */
function hostWritten(text: string): string {
  const m = /https?:\/\/([^/:?#\s"]+)/i.exec(text);
  return m ? m[1] : text;
}

/** The file entry's own rule: its origin, or the refusal. */
export function entryRule(entry: unknown): { origin: string } | { refusal: Refusal } {
  // An entry in origin form is an origin, whatever its name's labels look like.
  if (typeof entry === 'string' && isOriginForm(entry)) return { origin: entry };
  const written = typeof entry === 'string' ? entry : JSON.stringify(entry) ?? String(entry);
  // A day outside the origin's name is a day the entry carries.
  const outsideNames = written.replace(/https?:\/\/[^/\s"?#:]+/gi, '');
  if (DAY_IN_ENTRY.test(outsideNames)) return { refusal: refuse('refuse-entry-has-day', { host: hostWritten(written) }) };
  return { refusal: refuse('refuse-entry-not-origin', { entry: written }) };
}

/** The listed shared domain a hostname is, or ends in `.` and; `null` when none. */
export function sharedDomainOf(hostname: string): string | null {
  const host = hostname.toLowerCase().replace(/\.$/, '');
  return SHARED_DOMAINS.find((d) => host === d || host.endsWith(`.${d}`)) ?? null;
}

/** Rule 1, before any fetch: a public name, on no shared domain. */
export function originRule(origin: string): Refusal | null {
  const host = hostOfOrigin(origin);
  if (!isPublicHost(host)) return refuse('refuse-non-public', { host });
  const shared = sharedDomainOf(host);
  if (shared !== null) return refuse('refuse-shared-website', { host, 'shared-suffix': shared });
  return null;
}

// --- The server fetch -----------------------------------------------------------------

/** How long one fetch may take, connection to last byte. */
export const FETCH_TIMEOUT_MS = 10_000;
/** The most bytes one fetch reads; a longer body is not fetched. */
export const FETCH_MAX_BYTES = 1_048_576;

const NON_PUBLIC = new net.BlockList();
for (const [address, prefix] of [
  ['0.0.0.0', 8],
  ['10.0.0.0', 8],
  ['100.64.0.0', 10],
  ['127.0.0.0', 8],
  ['169.254.0.0', 16],
  ['172.16.0.0', 12],
  ['192.0.0.0', 24],
  ['192.0.2.0', 24],
  ['192.88.99.0', 24],
  ['192.168.0.0', 16],
  ['198.18.0.0', 15],
  ['198.51.100.0', 24],
  ['203.0.113.0', 24],
  ['224.0.0.0', 4],
  ['240.0.0.0', 4],
] as const) {
  NON_PUBLIC.addSubnet(address, prefix, 'ipv4');
}
for (const [address, prefix] of [
  ['64:ff9b::', 96],
  ['64:ff9b:1::', 48],
  ['100::', 64],
  ['2001::', 23],
  ['2001:db8::', 32],
  ['2002::', 16],
  ['3fff::', 20],
] as const) {
  NON_PUBLIC.addSubnet(address, prefix, 'ipv6');
}
const GLOBAL_UNICAST_V6 = new net.BlockList();
GLOBAL_UNICAST_V6.addSubnet('2000::', 3, 'ipv6');

/** Whether an IP address is one the check may connect to: a public unicast address. */
export function isPublicAddress(address: string, family?: number | string): boolean {
  const kind = net.isIP(address);
  if (kind === 0) return false;
  if (family !== undefined && String(family).replace('IPv', '') !== String(kind)) return false;
  if (kind === 4) return !NON_PUBLIC.check(address, 'ipv4');
  return GLOBAL_UNICAST_V6.check(address, 'ipv6') && !NON_PUBLIC.check(address, 'ipv6');
}

export type Resolve = (hostname: string) => Promise<{ address: string; family: number }[]>;

/** The system resolver, every address. */
export const systemResolve: Resolve = (hostname) => dns.promises.lookup(hostname, { all: true, verbatim: true });

/** An error that names no address: a refused or failed fetch is logged as a class only. */
class FetchRefused extends Error {
  code = 'ENOTPUBLIC';
  constructor() {
    super('the name does not resolve to public addresses only');
    this.name = 'FetchRefused';
  }
}

type LookupCallback = (err: Error | null, address: string | { address: string; family: number }[], family?: number) => void;

/**
 * The connection's resolver: every address the name resolves to must be public,
 * and the connection uses only the addresses checked here.
 */
export function publicLookup(resolve: Resolve, isPublic: (address: string, family: number) => boolean) {
  return (hostname: string, options: { all?: boolean } | number | undefined, callback: LookupCallback): void => {
    resolve(hostname).then(
      (addresses) => {
        if (addresses.length === 0 || !addresses.every((a) => isPublic(a.address, a.family))) {
          callback(new FetchRefused(), '', 0);
          return;
        }
        if (typeof options === 'object' && options?.all) callback(null, addresses);
        else callback(null, addresses[0].address, addresses[0].family);
      },
      (err: unknown) => callback(err instanceof Error ? err : new Error('resolve failed'), '', 0),
    );
  };
}

export interface FetchOptions {
  resolve?: Resolve;
  isPublic?: (address: string, family: number) => boolean;
  timeoutMs?: number;
  maxBytes?: number;
  /** Trust anchors for the TLS connection; the system's when absent. A test's own. */
  ca?: string;
}

/** A body's text, read as the site reads a record's file: UTF-8, with one byte order mark
 *  at the start skipped. `null` when its bytes are not UTF-8 or a second mark follows. */
function bodyText(body: Uint8Array<ArrayBuffer>): string | null {
  try {
    const text = decodeRecordBytes(body, 'The body');
    return text.startsWith('\ufeff') ? null : text;
  } catch {
    return null;
  }
}

/**
 * GET an https address under the rules above. The body's text (`bodyText`) when the
 * server answers 200 within the bounds; `null` otherwise, a redirect among them.
 */
export function fetchPublic(address: string, opts: FetchOptions = {}): Promise<string | null> {
  let url: URL;
  try {
    url = new URL(address);
  } catch {
    return Promise.resolve(null);
  }
  if (url.protocol !== 'https:' || url.username || url.password) return Promise.resolve(null);
  // A host written as an address is checked as written: the connection uses it
  // without a resolver.
  const hostname = url.hostname.replace(/^\[|\]$/g, '');
  const kind = net.isIP(hostname);
  if (kind !== 0 && !(opts.isPublic ?? isPublicAddress)(hostname, kind)) return Promise.resolve(null);
  const maxBytes = opts.maxBytes ?? FETCH_MAX_BYTES;
  return new Promise((resolve) => {
    let settled = false;
    const done = (value: string | null) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(value);
    };
    const req = https.request(
      {
        protocol: 'https:',
        hostname,
        port: url.port || 443,
        path: `${url.pathname}${url.search}`,
        method: 'GET',
        headers: { accept: 'application/json' },
        agent: false,
        lookup: publicLookup(opts.resolve ?? systemResolve, opts.isPublic ?? isPublicAddress) as never,
        ...(opts.ca ? { ca: opts.ca } : {}),
      },
      (res) => {
        if (res.statusCode !== 200) {
          res.resume();
          req.destroy();
          done(null);
          return;
        }
        const chunks: Buffer[] = [];
        let size = 0;
        res.on('data', (chunk: Buffer) => {
          size += chunk.length;
          if (size > maxBytes) {
            req.destroy();
            done(null);
            return;
          }
          chunks.push(chunk);
        });
        res.on('end', () => done(bodyText(Buffer.concat(chunks))));
        res.on('error', () => done(null));
      },
    );
    const timer = setTimeout(() => {
      req.destroy();
      done(null);
    }, opts.timeoutMs ?? FETCH_TIMEOUT_MS);
    req.on('error', () => done(null));
    req.end();
  });
}

/** What the check fetches with: an address in, the body's text or `null` out. */
export type FetchText = (address: string) => Promise<string | null>;

// --- Rules 2 to 6 ---------------------------------------------------------------------

/** What one check of one origin found. */
export type Outcome =
  | { kind: 'refused-before-fetch'; refusal: Refusal }
  | { kind: 'not-fetched'; refusal: Refusal }
  | { kind: 'failed'; refusal: Refusal }
  | {
      kind: 'passed';
      nodeId: string;
      /** Check #10's status is not `active`. */
      withdrawn: boolean;
      displayName: string;
      recordsList: string | null;
      filterPolicy: string | null;
      governance: string | null;
    };

function isObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function optionalString(v: unknown): string | null {
  return typeof v === 'string' && v !== '' ? v : null;
}

/** The checks rule 3 reads elsewhere: #5 (the key), #7 and #8 (rule 5) and #10's status (rule 6). */
const READ_BY_OWN_RULE: ReadonlySet<RejectingCheck['check']> = new Set(['#5', '#7', '#8']);

/** Check one origin that passed the entry rule and rule 1. */
export async function checkDeclaration(origin: string, fetchText: FetchText): Promise<Outcome> {
  const declarationAddress = `${origin}${DECLARATION_PATH}`;
  const notFetched: Outcome = { kind: 'not-fetched', refusal: refuse('refuse-not-fetched', { 'declaration-address': declarationAddress }) };
  const text = await fetchText(declarationAddress);
  if (text === null) return notFetched;
  let parsed: unknown;
  try {
    parsed = parseStrictJson(text);
  } catch (err) {
    // A file that repeats a member name is a file the command-line tool did not write.
    if (err instanceof Error && err.name === 'RepeatedMemberNameError') return { kind: 'failed', refusal: refuse('refuse-signature') };
    return notFetched;
  }
  // A declaration file carries its package inline, and the package names its origin.
  if (!isObject(parsed) || !isObject(parsed.package) || typeof parsed.package.hostIdentifier !== 'string') return notFetched;
  const commitment = parsed as unknown as Commitment;
  const pkg = parsed.package;

  // Rule 2: the declaration names the origin it was fetched from.
  if (pkg.hostIdentifier !== origin) {
    return {
      kind: 'failed',
      refusal: refuse('refuse-identity-mismatch', { 'declared-origin': String(pkg.hostIdentifier), 'fetched-origin': origin }),
    };
  }

  // Rule 3: the registry the declaration names, on its own origin, over https.
  const registryUrl = parsed.trustRegistryUrl;
  if (typeof registryUrl !== 'string' || registryUrl === '') {
    return { kind: 'failed', refusal: refuse('refuse-registry-not-named', { 'declared-origin': origin }) };
  }
  let registryOrigin: string;
  try {
    const u = new URL(registryUrl);
    registryOrigin = u.protocol === 'https:' ? u.origin : `${u.protocol}//${u.host}`;
  } catch {
    registryOrigin = registryUrl;
  }
  if (registryOrigin !== origin) {
    return { kind: 'failed', refusal: refuse('refuse-registry-other-origin', { 'registry-origin': registryOrigin, 'declared-origin': origin }) };
  }
  const registryText = await fetchText(registryUrl);
  let registry: TrustRegistry | undefined;
  if (registryText !== null) {
    try {
      registry = validateRegistry(parseStrictJson(registryText));
    } catch {
      registry = undefined;
    }
  }
  if (!registry) {
    return { kind: 'not-fetched', refusal: refuse('refuse-registry-not-fetched', { 'registry-address': registryUrl }) };
  }

  // The site's verify path, with the registry fetched from the declared URL; verify-core sends no request.
  // An error while verifying is a §9.2 rejection, rule 3's refuse-signature.
  let result: Awaited<ReturnType<typeof runVerify>>;
  let rejected: boolean;
  try {
    const input = buildVerifyInput(commitment, pkg, { offline: true });
    const lifecycle = resolveCarriedLifecycle(commitment, pkg, registry, 'declared-url');
    result = await runVerify(input, registry, lifecycle, 'declared-url', { offline: true });
    rejected = rejectingChecks(result).some((c) => !READ_BY_OWN_RULE.has(c.check));
  } catch {
    return { kind: 'failed', refusal: refuse('refuse-signature') };
  }
  if (!result.hasSigning || result.signatureValid !== true || rejected) return { kind: 'failed', refusal: refuse('refuse-signature') };

  // Rule 6 before the key's status: a declaration whose signature verifies and whose
  // check #10 reads withdrawn is withdrawn, whatever its key's status.
  if (result.lifecycle.status !== 'active') {
    return {
      kind: 'passed',
      nodeId: result.nodeId ?? commitment.packageHash,
      withdrawn: true,
      displayName: optionalString(pkg.displayName) ?? '',
      recordsList: optionalString(pkg.recordsList),
      filterPolicy: optionalString(pkg.filterPolicy),
      governance: optionalString(pkg.governance),
    };
  }
  if (result.keyTrust?.status !== 'active') return { kind: 'failed', refusal: refuse('refuse-key-inactive') };

  // Rule 4: consent and a name.
  const listIn = pkg.listIn;
  if (!Array.isArray(listIn) || !listIn.includes(INDEX_ORIGIN)) {
    return { kind: 'failed', refusal: refuse('refuse-index-not-named', { 'index-name': INDEX_ORIGIN }) };
  }
  const displayName = optionalString(pkg.displayName);
  if (displayName === null) return { kind: 'failed', refusal: refuse('refuse-no-display-name') };

  // Rule 5: a carried timestamp or log entry verifies offline, or refuses.
  const timestampFails = result.hasTimestamp && result.rfc3161?.verified !== true;
  const carriesLog = commitment.rekorEntryId != null || commitment.rekorInclusionProof != null || commitment.rekorEntryBody != null;
  const logFails = carriesLog && !(result.rekorInclusion?.inclusionVerified && result.rekorInclusion.checkpointVerified);
  if (timestampFails || logFails) return { kind: 'failed', refusal: refuse('refuse-timestamp-or-log') };

  return {
    kind: 'passed',
    nodeId: result.nodeId ?? commitment.packageHash,
    withdrawn: result.lifecycle.status !== 'active',
    displayName,
    recordsList: optionalString(pkg.recordsList),
    filterPolicy: optionalString(pkg.filterPolicy),
    governance: optionalString(pkg.governance),
  };
}

/** One file entry through every rule: the outcome of its check, or the refusal before any fetch. */
export async function checkEntry(entry: unknown, fetchText: FetchText): Promise<{ origin: string | null; outcome: Outcome }> {
  const ruled = entryRule(entry);
  if ('refusal' in ruled) return { origin: null, outcome: { kind: 'refused-before-fetch', refusal: ruled.refusal } };
  const before = originRule(ruled.origin);
  if (before) return { origin: ruled.origin, outcome: { kind: 'refused-before-fetch', refusal: before } };
  return { origin: ruled.origin, outcome: await checkDeclaration(ruled.origin, fetchText) };
}

// --- The check on a pull request ------------------------------------------------------

/** The entries a pull request adds: in the head's file and not in the base's. */
export function addedEntries(base: unknown, head: unknown): unknown[] {
  const before = new Set((Array.isArray(base) ? base : []).map((e) => JSON.stringify(e)));
  const seen = new Set<string>();
  const out: unknown[] = [];
  for (const e of Array.isArray(head) ? head : []) {
    const key = JSON.stringify(e);
    if (before.has(key) || seen.has(key)) continue;
    seen.add(key);
    out.push(e);
  }
  return out;
}

/** Each refusal the check prints for the entries a pull request adds, in the file's order. */
export async function checkPullRequest(base: unknown, head: unknown, fetchText: FetchText): Promise<Refusal[]> {
  const refusals: Refusal[] = [];
  for (const entry of addedEntries(base, head)) {
    const { outcome } = await checkEntry(entry, fetchText);
    if (outcome.kind !== 'passed') refusals.push(outcome.refusal);
  }
  return refusals;
}

/** The job's summary: each refusal's id, then its statement. Nothing else. A
 *  statement's `<`, `>` and `&` are escaped, so a placeholder such as
 *  `https://<your-host>` reads as written rather than as markup. */
export function summaryMarkdown(refusals: Refusal[]): string {
  const escape = (s: string) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  return refusals.map((r) => `\`${r.id}\`\n\n${escape(r.text)}\n`).join('\n');
}

/**
 * The pull request's check over the base's and the head's file text: the
 * summary, and the job's exit code, 1 when any added entry is refused. A head
 * file that is not JSON fails the job with no summary.
 */
export async function runPullRequestCheck(baseText: string | null, headText: string, fetchText: FetchText): Promise<{ summary: string; code: number }> {
  let head: unknown;
  try {
    head = JSON.parse(headText);
  } catch {
    return { summary: '', code: 1 };
  }
  let base: unknown = [];
  if (baseText !== null) {
    try {
      base = JSON.parse(baseText);
    } catch {
      base = [];
    }
  }
  const refusals = await checkPullRequest(base, Array.isArray(head) ? head : [head], fetchText);
  return { summary: summaryMarkdown(refusals), code: refusals.length > 0 ? 1 : 0 };
}

// --- The daily check: the one writer --------------------------------------------------

type Query = (text: string, params: unknown[]) => Promise<Record<string, unknown>[]>;

/** The hosts' table as the check reads it before a run. */
export const HOSTS_SQL =
  "SELECT origin, to_char(listed_day, 'YYYY-MM-DD') AS listed_day, to_char(latest_check_day, 'YYYY-MM-DD') AS checked_day, " +
  "to_char(last_good_day, 'YYYY-MM-DD') AS good_day, latest_result, withdrawn, withdrawn_node_ids, display_name, records_list, filter_policy, governance " +
  'FROM publisher_hosts';

/** One origin's row after a check. */
export const UPSERT_HOST_SQL =
  'INSERT INTO publisher_hosts (origin, listed_day, latest_check_day, last_good_day, latest_result, withdrawn, withdrawn_node_ids, ' +
  'display_name, records_list, filter_policy, governance) VALUES ($1, $2::date, $3::date, $4::date, $5, $6, $7::text[], $8, $9, $10, $11) ' +
  'ON CONFLICT (origin) DO UPDATE SET listed_day = EXCLUDED.listed_day, latest_check_day = EXCLUDED.latest_check_day, ' +
  'last_good_day = EXCLUDED.last_good_day, latest_result = EXCLUDED.latest_result, withdrawn = EXCLUDED.withdrawn, ' +
  'withdrawn_node_ids = EXCLUDED.withdrawn_node_ids, display_name = EXCLUDED.display_name, records_list = EXCLUDED.records_list, ' +
  'filter_policy = EXCLUDED.filter_policy, governance = EXCLUDED.governance';

/** The days a host was listed, kept until its month's total is stored. */
export const LISTED_DAYS_SQL =
  'INSERT INTO publisher_listed_days (day, host) SELECT d, $2::text FROM unnest($1::date[]) AS d ON CONFLICT (day, host) DO NOTHING';

/** A row whose origin left the file is deleted. */
export const DELETE_REMOVED_SQL = 'DELETE FROM publisher_hosts WHERE NOT (origin = ANY($1::text[]))';

/**
 * A finished month, stored once: its total across all websites, and whether it
 * is published, which it is when at least `$4` websites have lookups in it on
 * days they were not listed. The month's listed days are then removed. Both
 * parts read one snapshot, so the total reads the listed days before they go.
 */
export const STORE_MONTH_SQL =
  'WITH kept AS (INSERT INTO usage_months (month, lookups, shown) ' +
  'SELECT $1::text, coalesce(sum(c.lookups), 0), count(DISTINCT c.host) FILTER (WHERE l.host IS NULL) >= $4::integer ' +
  'FROM lookup_counts c LEFT JOIN publisher_listed_days l ON l.day = c.day AND l.host = c.host ' +
  'WHERE c.day >= $2::date AND c.day < $3::date ON CONFLICT (month) DO NOTHING RETURNING month) ' +
  'DELETE FROM publisher_listed_days WHERE day >= $2::date AND day < $3::date';

interface HostRow {
  origin: string;
  listedDay: string | null;
  checkedDay: string | null;
  goodDay: string | null;
  result: CheckResult | null;
  withdrawn: boolean;
  withdrawnNodeIds: string[];
  displayName: string | null;
  recordsList: string | null;
  filterPolicy: string | null;
  governance: string | null;
}

function rowOf(r: Record<string, unknown>): HostRow | null {
  if (typeof r.origin !== 'string') return null;
  const result = r.latest_result;
  return {
    origin: r.origin,
    listedDay: optionalString(r.listed_day),
    checkedDay: optionalString(r.checked_day),
    goodDay: optionalString(r.good_day),
    result: result === 'passed' || result === 'not-fetched' || result === 'failed' ? result : null,
    withdrawn: r.withdrawn === true,
    withdrawnNodeIds: Array.isArray(r.withdrawn_node_ids) ? r.withdrawn_node_ids.filter((v): v is string => typeof v === 'string') : [],
    displayName: optionalString(r.display_name),
    recordsList: optionalString(r.records_list),
    filterPolicy: optionalString(r.filter_policy),
    governance: optionalString(r.governance),
  };
}

function isListed(row: HostRow | undefined): boolean {
  return !!row && row.listedDay !== null && !row.withdrawn;
}

/** The row after a check: the outcome applied to the row before it, at `today`. */
export function nextRow(origin: string, prev: HostRow | undefined, outcome: Outcome, today: string): HostRow {
  const base: HostRow = prev ?? {
    origin,
    listedDay: null,
    checkedDay: null,
    goodDay: null,
    result: null,
    withdrawn: false,
    withdrawnNodeIds: [],
    displayName: null,
    recordsList: null,
    filterPolicy: null,
    governance: null,
  };
  if (outcome.kind === 'not-fetched') return { ...base, checkedDay: today, result: 'not-fetched' };
  if (outcome.kind === 'failed' || outcome.kind === 'refused-before-fetch') return { ...base, checkedDay: today, result: 'failed' };
  // Withdrawn: this declaration's own withdrawal, or a declaration withdrawn before and served again without it.
  if (outcome.withdrawn || base.withdrawnNodeIds.includes(outcome.nodeId)) {
    const ids = base.withdrawnNodeIds.includes(outcome.nodeId) ? base.withdrawnNodeIds : [...base.withdrawnNodeIds, outcome.nodeId];
    return { ...base, listedDay: null, checkedDay: today, result: 'passed', withdrawn: true, withdrawnNodeIds: ids };
  }
  return {
    ...base,
    listedDay: isListed(base) ? base.listedDay : today,
    checkedDay: today,
    goodDay: today,
    result: 'passed',
    withdrawn: false,
    displayName: outcome.displayName,
    recordsList: outcome.recordsList,
    filterPolicy: outcome.filterPolicy,
    governance: outcome.governance,
  };
}

/** Every UTC day from `from` to `to`, both included; at most `limit` of the latest. */
export function daysFrom(from: string, to: string, limit = 400): string[] {
  const out: string[] = [];
  for (let day = to; day >= from && out.length < limit; day = daysBefore(day, 1)) out.push(day);
  return out.reverse();
}

/** The days a host counts as listed for this run: from its previous check (or today, when it is newly listed) to today. */
function listedDaysOf(prev: HostRow | undefined, next: HostRow | null, today: string): string[] {
  if (isListed(prev)) return daysFrom(prev!.checkedDay ?? prev!.listedDay!, today);
  if (next && isListed(next)) return [today];
  return [];
}

function monthStart(month: string): string {
  return `${month}-01`;
}
function nextMonth(month: string): string {
  const [y, m] = month.split('-').map(Number);
  return m === 12 ? `${y + 1}-01` : `${y}-${String(m + 1).padStart(2, '0')}`;
}

export interface RunReport {
  checked: number;
  listed: number;
  removed: number;
  monthsStored: string[];
}

/**
 * The daily check: each origin in the merged file, then the rows of origins that
 * left it, then each finished month not yet stored. Re-running it on the same day
 * changes nothing further.
 */
export async function runDailyCheck(opts: {
  query: Query;
  entries: unknown;
  now: number;
  check: (entry: unknown) => Promise<{ origin: string | null; outcome: Outcome }>;
  log?: (line: string) => void;
}): Promise<RunReport> {
  const { query, now, check } = opts;
  const log = opts.log ?? ((line: string) => console.error(line));
  const today = utcDay(now);
  const prevRows = new Map<string, HostRow>();
  for (const r of await query(HOSTS_SQL, [])) {
    const row = rowOf(r);
    if (row) prevRows.set(row.origin, row);
  }

  const inFile: string[] = [];
  let listed = 0;
  const entries = Array.isArray(opts.entries) ? opts.entries : [];
  for (const entry of entries) {
    // One entry's error never stops the run for the others: its row stays as it was,
    // its origin stays in the file's set so the row is kept, and the error is logged
    // as a class only.
    let checked: { origin: string | null; outcome: Outcome };
    try {
      checked = await check(entry);
    } catch (err) {
      log(`publisher index: one entry's check failed (${err instanceof Error ? err.name : typeof err})`);
      const ruled = entryRule(entry);
      if ('origin' in ruled && !inFile.includes(ruled.origin)) inFile.push(ruled.origin);
      continue;
    }
    const { origin, outcome } = checked;
    if (origin === null || inFile.includes(origin)) continue;
    inFile.push(origin);
    const prev = prevRows.get(origin);
    const next = nextRow(origin, prev, outcome, today);
    const days = listedDaysOf(prev, next, today);
    // The listed days first, so a run that stops part-way loses none of them.
    if (days.length > 0) await query(LISTED_DAYS_SQL, [days, hostOfOrigin(origin)]);
    await query(UPSERT_HOST_SQL, [
      next.origin,
      next.listedDay,
      next.checkedDay,
      next.goodDay,
      next.result,
      next.withdrawn,
      next.withdrawnNodeIds,
      next.displayName,
      next.recordsList,
      next.filterPolicy,
      next.governance,
    ]);
    if (isListed(next)) listed++;
  }

  // An origin that left the file: its listed days up to today, then its row goes.
  const removed = [...prevRows.values()].filter((r) => !inFile.includes(r.origin));
  for (const row of removed) {
    const days = listedDaysOf(row, null, today);
    if (days.length > 0) await query(LISTED_DAYS_SQL, [days, hostOfOrigin(row.origin)]);
  }
  if (removed.length > 0) await query(DELETE_REMOVED_SQL, [inFile]);

  // Each finished month not yet stored, from the first counted one.
  const monthsStored: string[] = [];
  const [first] = await query(FIRST_DAY_SQL, []);
  const firstDay = optionalString(first?.first_day);
  if (firstDay !== null) {
    const stored = new Set((await query(STORED_MONTHS_SQL, [])).map((r) => r.month));
    const current = today.slice(0, 7);
    for (let month = firstDay.slice(0, 7); month < current; month = nextMonth(month)) {
      if (stored.has(month)) continue;
      await query(STORE_MONTH_SQL, [month, monthStart(month), monthStart(nextMonth(month)), USAGE_MIN_WEBSITES]);
      monthsStored.push(month);
    }
  }
  return { checked: inFile.length, listed, removed: removed.length, monthsStored };
}

// --- The daily check's route ----------------------------------------------------------

/** Whether `header` is `Bearer <secret>`, compared in constant time; never with no secret. */
export function authorized(header: string | null, secret: string | undefined): boolean {
  if (!secret || header === null) return false;
  const a = createHash('sha256').update(header).digest();
  const b = createHash('sha256').update(`Bearer ${secret}`).digest();
  return timingSafeEqual(a, b);
}

/**
 * The route's answer. 404 in a build without the count; 401, with nothing read
 * or written, unless the request carries `Authorization: Bearer <CRON_SECRET>`;
 * otherwise one run, then the pages that read the index regenerate.
 */
export async function handleCheckRequest(
  request: Request,
  deps: {
    countOn: boolean;
    secret: string | undefined;
    query: () => Promise<Query | null>;
    entries: unknown;
    now: () => number;
    check: (entry: unknown) => Promise<{ origin: string | null; outcome: Outcome }>;
    revalidate: (path: string) => void;
    log?: (line: string) => void;
  },
): Promise<Response> {
  const headers = { 'cache-control': 'no-store' };
  if (!deps.countOn) return new Response(null, { status: 404, headers });
  if (!authorized(request.headers.get('authorization'), deps.secret)) return new Response(null, { status: 401, headers });
  const log = deps.log ?? ((line: string) => console.error(line));
  const query = await deps.query();
  if (!query) {
    log('publisher index: run failed (no store)');
    return new Response(null, { status: 503, headers });
  }
  try {
    const report = await runDailyCheck({ query, entries: deps.entries, now: deps.now(), check: deps.check, log });
    for (const path of PATHS_TO_REVALIDATE) deps.revalidate(path);
    return Response.json(report, { headers });
  } catch (err) {
    log(`publisher index: run failed (${err instanceof Error ? err.name : typeof err})`);
    return new Response(null, { status: 500, headers });
  }
}

/** The pages that read the index, regenerated after each run. */
export const PATHS_TO_REVALIDATE = ['/publishers', '/usage', '/.well-known/typed-publisher-index.json'] as const;
