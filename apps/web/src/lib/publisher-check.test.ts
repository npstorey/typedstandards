// typedstandards#188, phase T2 of TS-INDEX: the publisher index's check — the
// listing rules (spec §8.15.4, hub ADR-0040 §D), its fetch, the check on a pull
// request, the daily check that is the index's one writer, and its route.
//
// WHAT IS DRIVEN.
//   - I2: each file entry through every rule, over fixture origins served by a fetch
//     the test gives: one that passes, and one for each refusal, each printing its
//     statement with its variables filled. Declarations are signed at test time with
//     produce-core from fresh seeds (`publisher-fixtures.test-support.ts`).
//   - Item 8: the withdrawal reading, three cases. Item 9 and ORCH's point 4: a
//     declaration withdrawn before stays withdrawn when served again.
//   - Item 14: the fetch connects only to a public address, the one it checked; a
//     fixture name that resolves to a non-public address is refused, and nothing
//     connects. The fetch follows no redirect and is bounded in time and size,
//     against a local TLS server.
//   - I4, I5, W0-22 = C, I12: the daily check over the in-memory tables
//     (`publisher-db.test-support.ts`), and its route's refusals.
//
// The new modules are loaded through specifiers the type checker does not resolve,
// so on the base each test fails at its import, and every commit type-checks.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import https from 'node:https';
import { spawnSync } from 'node:child_process';
import { source, SRC } from './tsx-render.test-support.ts';
import { declaration, hostFiles, newKey, registry, servedBy, SIGNER, withWithdrawal } from './publisher-fixtures.test-support.ts';
import { memoryDb, type Statements } from './publisher-db.test-support.ts';
import { T2_WORDS } from './publisher-words.test-support.ts';

/* eslint-disable @typescript-eslint/no-explicit-any */
type Mod = Record<string, any>;
const CHECK_MODULE = './publisher-check.ts';
const INDEX_MODULE = './publisher-index.ts';
async function check(): Promise<Mod> {
  return (await import(CHECK_MODULE)) as Mod;
}
async function index(): Promise<Mod> {
  return (await import(INDEX_MODULE)) as Mod;
}
async function statements(): Promise<Statements> {
  const c = await check();
  const i = await index();
  return {
    HOSTS_SQL: c.HOSTS_SQL,
    UPSERT_HOST_SQL: c.UPSERT_HOST_SQL,
    LISTED_DAYS_SQL: c.LISTED_DAYS_SQL,
    DELETE_REMOVED_SQL: c.DELETE_REMOVED_SQL,
    STORE_MONTH_SQL: c.STORE_MONTH_SQL,
    LISTED_SQL: i.LISTED_SQL,
    HOST_COUNTS_SQL: i.HOST_COUNTS_SQL,
    STORED_MONTHS_SQL: i.STORED_MONTHS_SQL,
    FIRST_DAY_SQL: i.FIRST_DAY_SQL,
  };
}

const ORIGIN = 'https://records.example.org';
const KEY = newKey('example:declaration-key');
const REGISTRY = registry([{ key: KEY }]);

/** The ruled statement for `id`, its variables filled. */
function ruled(id: string, vars: Record<string, string> = {}): string {
  const word = T2_WORDS[id];
  assert.ok(word, `${id} is in the words map`);
  return word.text.replace(/\{([a-z-]+)\}/g, (_, name: string) => {
    assert.ok(name in vars, `${id}: variable ${name}`);
    return vars[name];
  });
}

async function outcomeOf(entry: unknown, files: Record<string, unknown>) {
  const { checkEntry } = await check();
  const served = servedBy(files);
  const result = await checkEntry(entry, served.fetchText);
  return { ...result, asked: served.asked };
}

// --- I2: the rules, each refusal as ruled -------------------------------------------

test('I2: a declaration that meets every rule passes, and the check fetches its two files and nothing else', async () => {
  const d = declaration({ origin: ORIGIN, key: KEY, payload: { recordsList: `${ORIGIN}/records.json`, filterPolicy: 'http://records.example.org/policy' } });
  const r = await outcomeOf(ORIGIN, hostFiles(ORIGIN, d.view, REGISTRY));
  assert.equal(r.outcome.kind, 'passed');
  assert.equal(r.outcome.nodeId, d.nodeId);
  assert.equal(r.outcome.withdrawn, false);
  assert.equal(r.outcome.displayName, 'Example Records');
  assert.equal(r.outcome.recordsList, `${ORIGIN}/records.json`);
  assert.equal(r.outcome.filterPolicy, 'http://records.example.org/policy');
  assert.deepEqual(r.asked, [`${ORIGIN}/.well-known/typed-host.json`, `${ORIGIN}/.well-known/typed-publisher.json`]);
});

test('I2: the entry rule refuses each form buildHostNode refuses, and a day by its own rule', async () => {
  for (const entry of [
    'http://records.example.org',
    'https://records.example.org/path',
    'https://records.example.org/',
    'https://Records.example.org',
    'https://bücher.example.org',
    'https://records.example.org:443',
    'records.example.org',
    42,
  ]) {
    const r = await outcomeOf(entry, {});
    const written = typeof entry === 'string' ? entry : JSON.stringify(entry);
    assert.deepEqual(r.outcome, { kind: 'refused-before-fetch', refusal: { id: 'refuse-entry-not-origin', text: ruled('refuse-entry-not-origin', { entry: written }) } }, written);
    assert.deepEqual(r.asked, [], 'nothing fetched');
  }
  // An origin with a port other than 443 is in the form.
  const { isOriginForm } = await check();
  assert.equal(isOriginForm('https://records.example.org:8443'), true);
  for (const entry of ['https://records.example.org 2026-11-01', { origin: ORIGIN, listed: '2026-11-01' }]) {
    const r = await outcomeOf(entry, {});
    assert.deepEqual(r.outcome.refusal, { id: 'refuse-entry-has-day', text: ruled('refuse-entry-has-day', { host: 'records.example.org' }) });
    assert.deepEqual(r.asked, []);
  }
});

test('I2: a valid origin is never read as carrying a day; an entry that carries a day outside its origin is', async () => {
  const dated = 'https://2026-12-04.example.org';
  const r = await outcomeOf(dated, {});
  assert.equal(r.origin, dated, 'the origin passes the entry rule');
  assert.equal(r.outcome.refusal.id, 'refuse-not-fetched', 'and is checked');
  for (const entry of [`${dated} 2026-12-04`, { origin: dated, listed: '2026-11-01' }]) {
    const refused = await outcomeOf(entry, {});
    assert.deepEqual(refused.outcome.refusal, { id: 'refuse-entry-has-day', text: ruled('refuse-entry-has-day', { host: '2026-12-04.example.org' }) });
    assert.deepEqual(refused.asked, []);
  }
});

test('I2: rule 1 refuses a name that is not public, and a shared website, before any fetch', async () => {
  for (const [origin, host] of [
    ['https://localhost', 'localhost'],
    ['https://10.0.0.7', '10.0.0.7'],
    ['https://records.local', 'records.local'],
    ['https://intranet', 'intranet'],
    ['https://records.test', 'records.test'],
    ['https://[::1]', '[::1]'],
  ]) {
    const r = await outcomeOf(origin, {});
    assert.deepEqual(r.outcome.refusal, { id: 'refuse-non-public', text: ruled('refuse-non-public', { host }) }, origin);
    assert.deepEqual(r.asked, []);
  }
  // A copy of the host template that kept its account address (premise 18), and the shared domain itself.
  for (const [origin, host] of [
    ['https://example-account.github.io', 'example-account.github.io'],
    ['https://github.io', 'github.io'],
  ]) {
    const d = declaration({ origin, key: KEY });
    const r = await outcomeOf(origin, hostFiles(origin, d.view, REGISTRY));
    assert.deepEqual(r.outcome.refusal, { id: 'refuse-shared-website', text: ruled('refuse-shared-website', { host, 'shared-suffix': 'github.io' }) });
    assert.deepEqual(r.asked, []);
  }
});

test('I2: rule 2 — nothing served, or a declaration naming another origin', async () => {
  const r = await outcomeOf(ORIGIN, {});
  assert.deepEqual(r.outcome, {
    kind: 'not-fetched',
    refusal: { id: 'refuse-not-fetched', text: ruled('refuse-not-fetched', { 'declaration-address': `${ORIGIN}/.well-known/typed-host.json` }) },
  });
  assert.deepEqual(r.asked, [`${ORIGIN}/.well-known/typed-host.json`]);
  // Not JSON, or JSON that is no declaration file, is no declaration.
  for (const body of ['<html>not here</html>', '[]', { packageHash: 'ab'.repeat(32) }]) {
    const nf = await outcomeOf(ORIGIN, { [`${ORIGIN}/.well-known/typed-host.json`]: body });
    assert.equal(nf.outcome.refusal.id, 'refuse-not-fetched');
  }
  // A package without a string hostIdentifier is not a declaration file.
  const signed = declaration({ origin: ORIGIN, key: KEY }).view;
  const noIdentity = { ...signed, package: { ...(signed.package as Record<string, unknown>), hostIdentifier: undefined } };
  const noId = await outcomeOf(ORIGIN, hostFiles(ORIGIN, JSON.parse(JSON.stringify(noIdentity)), REGISTRY));
  assert.deepEqual(noId.outcome, r.outcome, 'refuse-not-fetched, as when nothing is served');
  assert.deepEqual(noId.asked, [`${ORIGIN}/.well-known/typed-host.json`]);
  const other = declaration({ origin: 'https://other.example.net', key: KEY, registryUrl: `${ORIGIN}/.well-known/typed-publisher.json` });
  const m = await outcomeOf(ORIGIN, hostFiles(ORIGIN, other.view, REGISTRY));
  assert.deepEqual(m.outcome.refusal, {
    id: 'refuse-identity-mismatch',
    text: ruled('refuse-identity-mismatch', { 'declared-origin': 'https://other.example.net', 'fetched-origin': ORIGIN }),
  });
});

test('I2: rule 3 — the registry on another origin, not fetched, a signature that does not verify, a key not active', async () => {
  for (const [registryUrl, registryOrigin] of [
    ['https://keys.example.net/.well-known/typed-publisher.json', 'https://keys.example.net'],
    ['http://records.example.org/.well-known/typed-publisher.json', 'http://records.example.org'],
  ]) {
    const d = declaration({ origin: ORIGIN, key: KEY, registryUrl });
    const r = await outcomeOf(ORIGIN, { [`${ORIGIN}/.well-known/typed-host.json`]: d.view, [registryUrl]: REGISTRY });
    assert.deepEqual(r.outcome.refusal, {
      id: 'refuse-registry-other-origin',
      text: ruled('refuse-registry-other-origin', { 'registry-origin': registryOrigin, 'declared-origin': ORIGIN }),
    });
    assert.deepEqual(r.asked, [`${ORIGIN}/.well-known/typed-host.json`], 'the registry on another origin is not fetched');
  }

  // The declaration fetched, its key registry not (ruled by the owner on 2026-12-04; the seat's 7396323419).
  const d = declaration({ origin: ORIGIN, key: KEY });
  const nf = await outcomeOf(ORIGIN, { [`${ORIGIN}/.well-known/typed-host.json`]: d.view });
  assert.deepEqual(nf.outcome, {
    kind: 'not-fetched',
    refusal: { id: 'refuse-registry-not-fetched', text: ruled('refuse-registry-not-fetched', { 'registry-address': `${ORIGIN}/.well-known/typed-publisher.json` }) },
  });
  assert.match(String(T2_WORDS['refuse-registry-not-fetched'].ruledOutside), /ruled by the owner on 2026-12-04/);
  const notRegistry = await outcomeOf(ORIGIN, hostFiles(ORIGIN, d.view, { keys: 'none' }));
  assert.equal(notRegistry.outcome.refusal.id, 'refuse-registry-not-fetched');

  // Altered after signing: the signature no longer covers what is served.
  const altered = JSON.parse(JSON.stringify(d.view));
  altered.package.displayName = 'Another Name';
  const sig = await outcomeOf(ORIGIN, hostFiles(ORIGIN, altered, REGISTRY));
  assert.deepEqual(sig.outcome, { kind: 'failed', refusal: { id: 'refuse-signature', text: ruled('refuse-signature') } });
  const badSig = JSON.parse(JSON.stringify(d.view));
  badSig.signature.signature = Buffer.alloc(64, 1).toString('base64');
  assert.equal((await outcomeOf(ORIGIN, hostFiles(ORIGIN, badSig, REGISTRY))).outcome.refusal.id, 'refuse-signature');

  // A key the registry lists as deprecated or revoked, or does not list.
  for (const reg of [registry([{ key: KEY, status: 'deprecated' }]), registry([{ key: KEY, status: 'revoked' }]), registry([{ key: newKey('example:other') }])]) {
    const r = await outcomeOf(ORIGIN, hostFiles(ORIGIN, d.view, reg));
    assert.deepEqual(r.outcome, { kind: 'failed', refusal: { id: 'refuse-key-inactive', text: ruled('refuse-key-inactive') } });
  }
  // A declaration file that names no key registry (ruled by the owner on 2026-12-04; the seat's 7397615461).
  const unnamed = { ...d.view };
  delete unnamed.trustRegistryUrl;
  const noUrl = await outcomeOf(ORIGIN, hostFiles(ORIGIN, unnamed, REGISTRY));
  assert.deepEqual(noUrl.outcome, {
    kind: 'failed',
    refusal: { id: 'refuse-registry-not-named', text: ruled('refuse-registry-not-named', { 'declared-origin': ORIGIN }) },
  });
  assert.deepEqual(noUrl.asked, [`${ORIGIN}/.well-known/typed-host.json`], 'no registry is fetched');
  assert.match(String(T2_WORDS['refuse-registry-not-named'].ruledOutside), /ruled by the owner on 2026-12-04 \(the seat's 7397615461\)/);
  assert.equal(T2_WORDS['refuse-registry-not-named'].pending, undefined);
  // A registry carried in the file is not read.
  const carried = { ...d.view, trustRegistry: REGISTRY };
  assert.equal((await outcomeOf(ORIGIN, hostFiles(ORIGIN, carried, registry([{ key: KEY, status: 'revoked' }])))).outcome.refusal.id, 'refuse-key-inactive');
});

test('I2: rule 4 — a decoy that does not name this index, and a declaration with no display name', async () => {
  const decoy = declaration({ origin: ORIGIN, key: KEY, payload: { listIn: ['https://index.example.net'] } });
  const r = await outcomeOf(ORIGIN, hostFiles(ORIGIN, decoy.view, REGISTRY));
  assert.deepEqual(r.outcome.refusal, { id: 'refuse-index-not-named', text: ruled('refuse-index-not-named', { 'index-name': 'https://typedstandards.org' }) });
  const noList = declaration({ origin: ORIGIN, key: KEY, payload: { listIn: undefined } });
  assert.equal((await outcomeOf(ORIGIN, hostFiles(ORIGIN, noList.view, REGISTRY))).outcome.refusal.id, 'refuse-index-not-named');
  const unnamed = declaration({ origin: ORIGIN, key: KEY, payload: { displayName: undefined } });
  const n = await outcomeOf(ORIGIN, hostFiles(ORIGIN, unnamed.view, REGISTRY));
  assert.deepEqual(n.outcome.refusal, { id: 'refuse-no-display-name', text: ruled('refuse-no-display-name') });
});

test('I2: rule 5 — a timestamp or a log entry carried and not verifying refuses; neither is required', async () => {
  const d = declaration({ origin: ORIGIN, key: KEY });
  for (const extra of [{ rfc3161Timestamp: 'AAAA' }, { rekorEntryId: 'c0ffee'.repeat(10) }]) {
    const r = await outcomeOf(ORIGIN, hostFiles(ORIGIN, { ...d.view, ...extra }, REGISTRY));
    assert.deepEqual(r.outcome, { kind: 'failed', refusal: { id: 'refuse-timestamp-or-log', text: ruled('refuse-timestamp-or-log') } }, Object.keys(extra)[0]);
    assert.equal(r.asked.length, 2, 'the check fetches nothing for the log entry');
  }
});

test('I2: a declaration whose requiresAdversarialEvalOnPublication object omits a member is listed', async () => {
  const d = declaration({ origin: ORIGIN, key: KEY, extraFields: { requiresAdversarialEvalOnPublication: { required: true } } });
  assert.deepEqual((d.view.package as Record<string, unknown>).requiresAdversarialEvalOnPublication, { required: true });
  const r = await outcomeOf(ORIGIN, hostFiles(ORIGIN, d.view, REGISTRY));
  assert.equal(r.outcome.kind, 'passed');
});

test('I2: the pull request\'s check prints the same statements for the same fixtures, for the entries it adds only', async () => {
  const { runPullRequestCheck, summaryMarkdown } = await check();
  const good = declaration({ origin: ORIGIN, key: KEY });
  const decoyOrigin = 'https://decoy.example.org';
  const decoy = declaration({ origin: decoyOrigin, key: KEY, payload: { listIn: ['https://index.example.net'] } });
  const noRegistryOrigin = 'https://no-registry.example.net';
  const noRegistry = declaration({ origin: noRegistryOrigin, key: KEY, registryUrl: null });
  assert.equal('trustRegistryUrl' in noRegistry.view, false);
  const files = {
    ...hostFiles(ORIGIN, good.view, REGISTRY),
    ...hostFiles(decoyOrigin, decoy.view, REGISTRY),
    [`${noRegistryOrigin}/.well-known/typed-host.json`]: noRegistry.view,
  };
  const head = [ORIGIN, decoyOrigin, noRegistryOrigin, 'https://example-account.github.io', 'https://missing.example.org', 'https://records.example.net/', 'https://already.example.org'];
  const base = ['https://already.example.org'];
  const served = servedBy(files);
  const { summary, code } = await runPullRequestCheck(JSON.stringify(base), JSON.stringify(head), served.fetchText);
  const expected = [
    { id: 'refuse-index-not-named', text: ruled('refuse-index-not-named', { 'index-name': 'https://typedstandards.org' }) },
    { id: 'refuse-registry-not-named', text: ruled('refuse-registry-not-named', { 'declared-origin': noRegistryOrigin }) },
    { id: 'refuse-shared-website', text: ruled('refuse-shared-website', { host: 'example-account.github.io', 'shared-suffix': 'github.io' }) },
    { id: 'refuse-not-fetched', text: ruled('refuse-not-fetched', { 'declaration-address': 'https://missing.example.org/.well-known/typed-host.json' }) },
    { id: 'refuse-entry-not-origin', text: ruled('refuse-entry-not-origin', { entry: 'https://records.example.net/' }) },
  ];
  assert.equal(summary, summaryMarkdown(expected));
  assert.equal(code, 1);
  // Each statement reads as ruled once the summary's markdown is rendered: its placeholder is escaped, not markup.
  assert.match(summary, /as in https:\/\/&lt;your-host&gt;\. Write an internationalized name/);
  assert.ok(
    summary.includes(
      '`refuse-registry-not-named`\n\nThe declaration file names no key registry. Build your declaration file again naming the key registry on https://no-registry.example.net, and serve that file.\n',
    ),
    'the summary prints the new refusal with its origin filled',
  );
  assert.equal(
    summary.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&'),
    expected.map((e) => `\`${e.id}\`\n\n${e.text}\n`).join('\n'),
  );
  assert.ok(!served.asked.some((a) => a.startsWith('https://already.example.org')), 'an entry the base has is not checked');
  // An added entry that passes prints nothing.
  const pass = await runPullRequestCheck('[]', JSON.stringify([ORIGIN]), servedBy(files).fetchText);
  assert.deepEqual(pass, { summary: '', code: 0 });
  // An empty list has no entry to check, so nothing is fetched. The list is given here, not read from the repository's file, which changes with each listing.
  const empty = await runPullRequestCheck(null, '[]', async () => assert.fail('no fetch'));
  assert.deepEqual(empty, { summary: '', code: 0 });
});

// --- Item 8 and item 9: withdrawals ---------------------------------------------------

test('item 8: a withdrawal by the declaration\'s own key, or by another key its registry lists under the same identifier, withdraws; an unlisted key does not', async () => {
  const other = newKey('example:second-key');
  const unlisted = newKey('example:unlisted-key');
  const reg = registry([{ key: KEY }, { key: other }]);
  const d = declaration({ origin: ORIGIN, key: KEY });
  const own = await outcomeOf(ORIGIN, hostFiles(ORIGIN, withWithdrawal(d, KEY), reg));
  assert.equal(own.outcome.kind, 'passed');
  assert.equal(own.outcome.withdrawn, true, 'own key');
  const listed = await outcomeOf(ORIGIN, hostFiles(ORIGIN, withWithdrawal(d, other), reg));
  assert.equal(listed.outcome.withdrawn, true, 'another key the registry lists under the same identifier');
  const notListed = await outcomeOf(ORIGIN, hostFiles(ORIGIN, withWithdrawal(d, unlisted), reg));
  assert.equal(notListed.outcome.kind, 'passed');
  assert.equal(notListed.outcome.withdrawn, false, 'a key the registry does not list');
  assert.equal(SIGNER.identifier, 'org:example-records');
});

// --- Item 14: the fetch ---------------------------------------------------------------

test('item 14: an address is public only when it is public unicast', async () => {
  const { isPublicAddress } = await check();
  for (const a of ['93.184.215.14', '1.1.1.1', '2606:4700:4700::1111']) assert.equal(isPublicAddress(a), true, a);
  for (const a of [
    '10.0.0.7', '127.0.0.1', '169.254.169.254', '172.16.0.1', '192.168.1.1', '100.64.0.1', '0.0.0.0', '192.0.2.1', '198.18.0.1', '224.0.0.1', '255.255.255.255',
    '::1', '::', 'fe80::1', 'fc00::1', 'fd12:3456::1', '::ffff:10.0.0.7', '64:ff9b::a00:7', '2001:db8::1', 'ff02::1', 'not-an-address',
  ]) {
    assert.equal(isPublicAddress(a), false, a);
  }
});

/** A TLS server on 127.0.0.1 with a certificate made for this run; each handler by path. */
async function tlsServer(handlers: Record<string, (res: import('node:http').ServerResponse) => void>) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'publisher-check-'));
  const made = spawnSync('openssl', [
    'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-days', '1',
    '-subj', '/CN=records.example.org', '-addext', 'subjectAltName=DNS:records.example.org',
    '-keyout', path.join(dir, 'k.pem'), '-out', path.join(dir, 'c.pem'),
  ]);
  assert.equal(made.status, 0, made.stderr?.toString());
  const cert = fs.readFileSync(path.join(dir, 'c.pem'), 'utf8');
  const server = https.createServer({ key: fs.readFileSync(path.join(dir, 'k.pem')), cert }, (req, res) => {
    requests.push(req.url ?? '');
    (handlers[req.url ?? ''] ?? ((r) => r.writeHead(404).end()))(res);
  });
  const requests: string[] = [];
  let connections = 0;
  server.on('connection', () => connections++);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = (server.address() as net.AddressInfo).port;
  return {
    cert,
    port,
    requests,
    connections: () => connections,
    close: () => new Promise<void>((resolve) => server.close(() => { fs.rmSync(dir, { recursive: true, force: true }); resolve(); })),
  };
}

test('item 14: a fixture name that resolves to a non-public address is refused, refuse-not-fetched, and nothing connects', async () => {
  const { checkEntry, fetchPublic } = await check();
  const server = await tlsServer({ '/.well-known/typed-host.json': (res) => res.writeHead(200).end('{}') });
  try {
    const origin = `https://records.example.org:${server.port}`;
    const resolve = async () => [{ address: '127.0.0.1', family: 4 }];
    const resolved: string[] = [];
    const r = await checkEntry(origin, (address: string) =>
      fetchPublic(address, { resolve: async (h: string) => (resolved.push(h), resolve()), ca: server.cert }),
    );
    assert.deepEqual(r.outcome, {
      kind: 'not-fetched',
      refusal: { id: 'refuse-not-fetched', text: ruled('refuse-not-fetched', { 'declaration-address': `${origin}/.well-known/typed-host.json` }) },
    });
    assert.deepEqual(resolved, ['records.example.org'], 'the name was resolved, and its address checked');
    assert.equal(server.connections(), 0, 'nothing connected');
    // A name with one public and one non-public address is refused too.
    const mixed = await fetchPublic(`${origin}/x`, { resolve: async () => [{ address: '93.184.215.14', family: 4 }, { address: '10.0.0.7', family: 4 }], ca: server.cert });
    assert.equal(mixed, null);
    // Seen working: allowed by the test, the same fetch connects to the address it checked and reads the file.
    const body = await fetchPublic(`${origin}/.well-known/typed-host.json`, { resolve, isPublic: () => true, ca: server.cert });
    assert.equal(body, '{}');
    assert.equal(server.connections(), 1);
  } finally {
    await server.close();
  }
});

test('item 14: the fetch connects only to a public address, however the address is written', async () => {
  const { fetchPublic } = await check();
  const server = await tlsServer({ '/ok.json': (res) => res.writeHead(200).end('{}') });
  try {
    const resolved: string[] = [];
    const resolve = async (h: string) => (resolved.push(h), [{ address: '127.0.0.1', family: 4 }]);
    for (const address of [`https://127.0.0.1:${server.port}/ok.json`, `https://[::1]:${server.port}/ok.json`]) {
      assert.equal(await fetchPublic(address, { resolve, ca: server.cert }), null, address);
    }
    assert.equal(server.connections(), 0, 'nothing connected');
    // Seen working: allowed by the test, the same written address is connected to.
    await fetchPublic(`https://127.0.0.1:${server.port}/ok.json`, { resolve, isPublic: () => true, ca: server.cert });
    assert.equal(server.connections(), 1);
  } finally {
    await server.close();
  }
});

test('item 14 and rule 2: the fetch follows no redirect, and is bounded in size and time', async () => {
  const { fetchPublic, FETCH_TIMEOUT_MS, FETCH_MAX_BYTES } = await check();
  assert.equal(FETCH_TIMEOUT_MS, 10_000);
  assert.equal(FETCH_MAX_BYTES, 1_048_576);
  const server = await tlsServer({
    '/.well-known/typed-host.json': (res) => res.writeHead(301, { location: '/elsewhere.json' }).end(),
    '/elsewhere.json': (res) => res.writeHead(200).end('{}'),
    '/big.json': (res) => res.writeHead(200).end('x'.repeat(2048)),
    '/slow.json': () => undefined,
    '/ok.json': (res) => res.writeHead(200).end('{"ok":true}'),
  });
  const opts = { resolve: async () => [{ address: '127.0.0.1', family: 4 }], isPublic: () => true, ca: server.cert };
  const at = (p: string) => `https://records.example.org:${server.port}${p}`;
  try {
    assert.equal(await fetchPublic(at('/.well-known/typed-host.json'), opts), null, 'a redirect is not followed');
    assert.ok(!server.requests.includes('/elsewhere.json'), 'its target is never requested');
    assert.equal(await fetchPublic(at('/big.json'), { ...opts, maxBytes: 1024 }), null, 'over the size cap');
    assert.equal(await fetchPublic(at('/slow.json'), { ...opts, timeoutMs: 200 }), null, 'past the timeout');
    assert.equal(await fetchPublic(at('/ok.json'), opts), '{"ok":true}');
    assert.equal(await fetchPublic(`http://records.example.org:${server.port}/ok.json`, opts), null, 'https only');
  } finally {
    await server.close();
  }
});

test('the fetch reads UTF-8 text, skips one byte order mark at its start, and refuses any other bytes', async () => {
  const { checkEntry, fetchPublic } = await check();
  const BOM = [0xef, 0xbb, 0xbf];
  const text = [...Buffer.from('{"name":"é"}')];
  const notUtf8 = Buffer.from([...Buffer.from('{"name":"'), 0xff, ...Buffer.from('"}')]);
  const serve = (bytes: number[] | Buffer) => (res: import('node:http').ServerResponse) => res.writeHead(200).end(Buffer.from(bytes));
  const server = await tlsServer({
    '/ok.json': serve(text),
    '/mark.json': serve([...BOM, ...text]),
    '/two-marks.json': serve([...BOM, ...BOM, ...text]),
    '/not-utf8.json': serve(notUtf8),
    '/.well-known/typed-host.json': serve(notUtf8),
  });
  const opts = { resolve: async () => [{ address: '127.0.0.1', family: 4 }], isPublic: () => true, ca: server.cert };
  const origin = `https://records.example.org:${server.port}`;
  try {
    assert.equal(await fetchPublic(`${origin}/ok.json`, opts), '{"name":"é"}');
    assert.equal(await fetchPublic(`${origin}/mark.json`, opts), '{"name":"é"}');
    assert.equal(await fetchPublic(`${origin}/two-marks.json`, opts), null);
    assert.equal(await fetchPublic(`${origin}/not-utf8.json`, opts), null);
    const { outcome } = await checkEntry(origin, (address: string) => fetchPublic(address, opts));
    assert.deepEqual(outcome, {
      kind: 'not-fetched',
      refusal: { id: 'refuse-not-fetched', text: ruled('refuse-not-fetched', { 'declaration-address': `${origin}/.well-known/typed-host.json` }) },
    });
  } finally {
    await server.close();
  }
});

// --- The daily check ------------------------------------------------------------------

const DAY = (d: string) => Date.parse(`${d}T04:17:00Z`);

/** The daily check over the in-memory tables, with the files each origin serves today. */
async function run(db: ReturnType<typeof memoryDb>, entries: unknown[], files: Record<string, unknown>, day: string) {
  const { runDailyCheck, checkEntry } = await check();
  const served = servedBy(files);
  return runDailyCheck({ query: db.query, entries, now: DAY(day), check: (e: unknown) => checkEntry(e, served.fetchText) });
}
async function page(db: ReturnType<typeof memoryDb>, day: string) {
  const { publisherIndexStore, readPublishers } = await index();
  return readPublishers(publisherIndexStore(db.query), DAY(day));
}

test('I12: the hosts\' table holds a row for no origin outside the merged file, and an origin removed from the file loses its row at the next run', async () => {
  const db = memoryDb(await statements());
  const second = 'https://second.example.net';
  const d1 = declaration({ origin: ORIGIN, key: KEY });
  const d2 = declaration({ origin: second, key: KEY });
  const files = { ...hostFiles(ORIGIN, d1.view, REGISTRY), ...hostFiles(second, d2.view, REGISTRY) };
  await run(db, [ORIGIN, second, 'https://example-account.github.io/x'], files, '2026-12-10');
  assert.deepEqual([...db.hosts.keys()].sort(), [ORIGIN, second]);
  const report = await run(db, [ORIGIN], files, '2026-12-11');
  assert.deepEqual([...db.hosts.keys()], [ORIGIN]);
  assert.equal(report.removed, 1);
  for (const row of db.hosts.values()) assert.ok([ORIGIN].includes(row.origin));
});

test('I4: a count covers the days from the listed day on, which the check sets; a backdated declaration changes nothing', async () => {
  const db = memoryDb(await statements());
  // The declaration and the pull request name an earlier day; the check lists on the day it passes.
  const d = declaration({ origin: ORIGIN, key: KEY, createdAt: '2026-10-01T00:00:00.000Z' });
  db.lookups.push(['2026-12-08', 'records.example.org', 700], ['2026-12-09', 'records.example.org', 50]);
  await run(db, [ORIGIN], hostFiles(ORIGIN, d.view, REGISTRY), '2026-12-10');
  db.lookups.push(['2026-12-10', 'records.example.org', 5], ['2026-12-11', 'records.example.org', 6]);
  const p = await page(db, '2026-12-11');
  assert.equal(p.state, 'listed');
  assert.equal(p.publishers[0].listedDay, '2026-12-10');
  assert.deepEqual(p.publishers[0].counts, { last30: 11, sinceListed: 11 });
  // "Last 30 days" is the current UTC day and the 29 before it, never before the listed day.
  await run(db, [ORIGIN], hostFiles(ORIGIN, d.view, REGISTRY), '2027-01-15');
  db.lookups.push(['2027-01-15', 'records.example.org', 100]);
  const later = await page(db, '2027-01-15');
  assert.deepEqual(later.publishers[0].counts, { last30: 100, sinceListed: 111 });
  const edge = await page(db, '2027-01-09');
  assert.deepEqual(edge.publishers[0].counts, { last30: 6 + 100, sinceListed: 111 }, 'from 2026-12-11 on, and every row the store holds');
});

test('I4: the two spellings read two counts', async () => {
  const db = memoryDb(await statements());
  const www = 'https://www.example.org';
  const bare = 'https://example.org';
  const files = {
    ...hostFiles(www, declaration({ origin: www, key: KEY, payload: { displayName: 'WWW Example' } }).view, REGISTRY),
    ...hostFiles(bare, declaration({ origin: bare, key: KEY, payload: { displayName: 'Bare Example' } }).view, REGISTRY),
  };
  await run(db, [www, bare], files, '2026-12-10');
  db.lookups.push(['2026-12-10', 'www.example.org', 3], ['2026-12-10', 'example.org', 40]);
  const p = await page(db, '2026-12-10');
  assert.deepEqual(
    p.publishers.map((x: any) => [x.origin, x.counts.sinceListed]),
    [[bare, 40], [www, 3]],
  );
});

test('I4: each origin on one hostname shows the hostname\'s count once', async () => {
  const db = memoryDb(await statements());
  const plain = 'https://records.example.org';
  const ported = 'https://records.example.org:8443';
  const files = {
    ...hostFiles(plain, declaration({ origin: plain, key: KEY, payload: { displayName: 'Plain' } }).view, REGISTRY),
    ...hostFiles(ported, declaration({ origin: ported, key: KEY, payload: { displayName: 'Ported' } }).view, REGISTRY),
  };
  await run(db, [plain, ported], files, '2026-12-10');
  db.lookups.push(['2026-12-10', 'records.example.org', 7], ['2026-12-11', 'records.example.org', 5]);
  const p = await page(db, '2026-12-11');
  assert.deepEqual(
    p.publishers.map((x: any) => [x.origin, x.counts]),
    [[plain, { last30: 12, sinceListed: 12 }], [ported, { last30: 12, sinceListed: 12 }]],
  );
});

test('I4 and ORCH point 4: listed, withdrawn, listed again by a new declaration; only the last listing\'s lookups are published, and each withdrawn declaration stays withdrawn', async () => {
  const db = memoryDb(await statements());
  const host = 'records.example.org';
  const a = declaration({ origin: ORIGIN, key: KEY });
  const b = declaration({ origin: ORIGIN, key: KEY, payload: { displayName: 'Example Records B' } });
  await run(db, [ORIGIN], hostFiles(ORIGIN, a.view, REGISTRY), '2026-12-01');
  db.lookups.push(['2026-12-02', host, 1000]);
  await run(db, [ORIGIN], hostFiles(ORIGIN, withWithdrawal(a, KEY), REGISTRY), '2026-12-03');
  assert.equal((await page(db, '2026-12-03')).state, 'empty', 'withdrawn: off the page');
  db.lookups.push(['2026-12-04', host, 200]);
  // A served again without its withdrawal stays withdrawn.
  await run(db, [ORIGIN], hostFiles(ORIGIN, a.view, REGISTRY), '2026-12-05');
  assert.equal((await page(db, '2026-12-05')).state, 'empty');
  // While its site cannot be reached, it stays off.
  await run(db, [ORIGIN], {}, '2026-12-06');
  assert.equal((await page(db, '2026-12-06')).state, 'empty');
  // A new declaration lists it again from a new day.
  await run(db, [ORIGIN], hostFiles(ORIGIN, b.view, REGISTRY), '2026-12-07');
  db.lookups.push(['2026-12-07', host, 30]);
  const again = await page(db, '2026-12-08');
  assert.equal(again.publishers[0].listedDay, '2026-12-07');
  assert.deepEqual(again.publishers[0].counts, { last30: 30, sinceListed: 30 });
  // B withdrawn; then A served again without its withdrawal: A stays withdrawn.
  await run(db, [ORIGIN], hostFiles(ORIGIN, withWithdrawal(b, KEY), REGISTRY), '2026-12-09');
  await run(db, [ORIGIN], hostFiles(ORIGIN, a.view, REGISTRY), '2026-12-10');
  assert.equal((await page(db, '2026-12-10')).state, 'empty');
  const row = db.hosts.get(ORIGIN)!;
  assert.deepEqual(row.withdrawn_node_ids, [a.nodeId, b.nodeId], 'the withdrawn declarations\' nodeIds, in one field');
  assert.equal(row.withdrawn, true);
  // And B served again without its withdrawal stays withdrawn too.
  await run(db, [ORIGIN], hostFiles(ORIGIN, b.view, REGISTRY), '2026-12-11');
  assert.equal((await page(db, '2026-12-11')).state, 'empty');
});

test('I5: a listed host that cannot be fetched stays listed, marked, with its counts; a registry not fetched marks it the same way', async () => {
  const db = memoryDb(await statements());
  const d = declaration({ origin: ORIGIN, key: KEY });
  await run(db, [ORIGIN], hostFiles(ORIGIN, d.view, REGISTRY), '2026-12-10');
  db.lookups.push(['2026-12-11', 'records.example.org', 9]);
  await run(db, [ORIGIN], {}, '2026-12-12');
  let p = await page(db, '2026-12-12');
  assert.equal(p.publishers[0].mark, 'unreachable');
  assert.equal(p.publishers[0].checkedDay, '2026-12-12');
  assert.equal(p.publishers[0].goodDay, '2026-12-10');
  assert.deepEqual(p.publishers[0].counts, { last30: 9, sinceListed: 9 });
  await run(db, [ORIGIN], { [`${ORIGIN}/.well-known/typed-host.json`]: d.view }, '2026-12-13');
  p = await page(db, '2026-12-13');
  assert.equal(p.publishers[0].mark, 'unreachable', 'the declaration fetched, its key registry not');
  assert.equal(p.publishers[0].listedDay, '2026-12-10');
});

test('I5 and W0-22 = C: a listed host whose declaration fails stays listed, marked, keeps its listed day, and shows no count until it passes again', async () => {
  const db = memoryDb(await statements());
  const d = declaration({ origin: ORIGIN, key: KEY });
  await run(db, [ORIGIN], hostFiles(ORIGIN, d.view, REGISTRY), '2026-12-10');
  db.lookups.push(['2026-12-10', 'records.example.org', 4], ['2026-12-11', 'records.example.org', 5]);
  // The registry now lists the key as revoked: fetched, and it does not pass.
  await run(db, [ORIGIN], hostFiles(ORIGIN, d.view, registry([{ key: KEY, status: 'revoked' }])), '2026-12-12');
  db.lookups.push(['2026-12-12', 'records.example.org', 6]);
  const failing = await page(db, '2026-12-12');
  assert.equal(failing.publishers[0].mark, 'failed');
  assert.equal(failing.publishers[0].listedDay, '2026-12-10');
  assert.equal(failing.publishers[0].goodDay, '2026-12-10');
  assert.equal(failing.publishers[0].counts, null, 'not shown');
  const { indexFile } = await index();
  const file = indexFile(failing.publishers);
  assert.equal('lookupsLast30Days' in file.publishers[0] || 'lookupsSinceListed' in file.publishers[0], false, 'the file carries no number for it');
  // Its failing days stay listed days.
  assert.ok(db.listedDays.has('2026-12-12 records.example.org'));
  await run(db, [ORIGIN], hostFiles(ORIGIN, d.view, REGISTRY), '2026-12-13');
  const back = await page(db, '2026-12-13');
  assert.equal(back.publishers[0].mark, null);
  assert.deepEqual(back.publishers[0].counts, { last30: 15, sinceListed: 15 }, 'every day since the listed day');
  // A declaration that never passed lists nothing.
  const db2 = memoryDb(await statements());
  await run(db2, [ORIGIN], hostFiles(ORIGIN, d.view, registry([{ key: KEY, status: 'revoked' }])), '2026-12-10');
  assert.equal((await page(db2, '2026-12-10')).state, 'empty');
});

test('the daily check run twice in a day changes nothing further', async () => {
  const db = memoryDb(await statements(), [['2026-11-03', 'a.example.net', 1]]);
  const d = declaration({ origin: ORIGIN, key: KEY });
  const files = hostFiles(ORIGIN, d.view, REGISTRY);
  await run(db, [ORIGIN], files, '2026-12-10');
  const snapshot = JSON.stringify([[...db.hosts], [...db.listedDays], [...db.months]]);
  const second = await run(db, [ORIGIN], files, '2026-12-10');
  assert.deepEqual(second.monthsStored, []);
  assert.equal(JSON.stringify([[...db.hosts], [...db.listedDays], [...db.months]]), snapshot);
});

// --- Withdrawal first -------------------------------------------------------------------

test('a declaration whose signature verifies and whose check #10 reads withdrawn is withdrawn, whatever its key\'s status', async () => {
  const { indexFile } = await index();
  for (const status of ['deprecated', 'revoked'] as const) {
    const db = memoryDb(await statements());
    const d = declaration({ origin: ORIGIN, key: KEY });
    await run(db, [ORIGIN], hostFiles(ORIGIN, d.view, REGISTRY), '2026-12-10');
    assert.equal((await page(db, '2026-12-10')).state, 'listed');
    await run(db, [ORIGIN], hostFiles(ORIGIN, withWithdrawal(d, KEY), registry([{ key: KEY, status }])), '2026-12-11');
    const p = await page(db, '2026-12-11');
    assert.equal(p.state, 'empty', `${status}: off the page at that run`);
    assert.deepEqual(indexFile(p.state === 'listed' ? p.publishers : []).publishers, [], `${status}: off the file`);
    assert.deepEqual(db.hosts.get(ORIGIN)?.withdrawn_node_ids, [d.nodeId]);
    // Withdrawn, its registry no longer served: it stays off (declare-daily-check, declare-withdraw-leaves).
    await run(db, [ORIGIN], { [`${ORIGIN}/.well-known/typed-host.json`]: withWithdrawal(d, KEY) }, '2026-12-12');
    assert.equal((await page(db, '2026-12-12')).state, 'empty', `${status}: stays off`);
  }
});

// --- One entry's error never stops the run for the others -----------------------------

test('an error while verifying a fetched declaration reads as refuse-signature', async () => {
  const d = declaration({ origin: ORIGIN, key: KEY });
  const r = await outcomeOf(ORIGIN, hostFiles(ORIGIN, { ...d.view, lifecycleAttestations: 42 }, REGISTRY));
  assert.deepEqual(r.outcome, { kind: 'failed', refusal: { id: 'refuse-signature', text: ruled('refuse-signature') } });
});

test('an error in one entry\'s check leaves its row as it was, keeps it in the file, logs its class only, and the run goes on', async () => {
  const { runDailyCheck, checkEntry } = await check();
  const first = 'https://first.example.net';
  const db = memoryDb(await statements(), [['2026-11-05', 'a.example.net', 1], ['2026-11-06', 'b.example.net', 1], ['2026-11-07', 'c.example.net', 1]]);
  const before = {
    origin: first, listed_day: '2026-11-01', checked_day: '2026-12-09', good_day: '2026-12-09', latest_result: 'passed', withdrawn: false,
    withdrawn_node_ids: [], display_name: 'First', records_list: null, filter_policy: null, governance: null,
  };
  db.hosts.set(first, { ...before });
  const d = declaration({ origin: ORIGIN, key: KEY });
  const served = servedBy(hostFiles(ORIGIN, d.view, REGISTRY));
  const lines: string[] = [];
  const report = await runDailyCheck({
    query: db.query,
    entries: [first, ORIGIN],
    now: DAY('2026-12-10'),
    check: async (e: unknown) => {
      if (e === first) throw new TypeError('a message that names nothing here');
      return checkEntry(e, served.fetchText);
    },
    log: (line: string) => lines.push(line),
  });
  assert.equal(db.hosts.get(ORIGIN)?.listed_day, '2026-12-10', 'the second entry is still checked');
  assert.deepEqual(db.hosts.get(first), before, 'the first origin\'s row is unchanged, and not deleted');
  assert.deepEqual(report.monthsStored, ['2026-11'], 'the months are still stored');
  assert.equal(report.removed, 0);
  assert.deepEqual(lines, ['publisher index: one entry\'s check failed (TypeError)']);
});

// --- I12: the schedule, the only writer, the secret -----------------------------------

test('I12: vercel.json runs the check\'s route once a day', () => {
  const config = JSON.parse(fs.readFileSync(path.join(SRC, '..', 'vercel.json'), 'utf8')) as { crons: { path: string; schedule: string }[] };
  assert.equal(config.crons.length, 1);
  assert.equal(config.crons[0].path, '/api/publisher-check');
  assert.match(config.crons[0].schedule, /^\d{1,2} \d{1,2} \* \* \*$/, 'a minute and an hour, every day');
  assert.ok(fs.existsSync(path.join(SRC, 'app', 'api', 'publisher-check', 'route.ts')));
});

test('I12: only the check\'s module writes the check\'s tables', () => {
  const writers: string[] = [];
  const walk = (dir: string): void => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (/\.tsx?$/.test(entry.name) && !/\.test(-support)?\.ts$|test-support/.test(entry.name)) {
        const text = fs.readFileSync(full, 'utf8');
        if (/(INSERT INTO|UPDATE|DELETE FROM)\s+(publisher_hosts|publisher_listed_days|usage_months)\b/.test(text)) writers.push(path.relative(SRC, full));
      }
    }
  };
  walk(SRC);
  assert.deepEqual(writers, [path.join('lib', 'publisher-check.ts')]);
  assert.doesNotMatch(source('lib/publisher-index.ts'), /\b(INSERT|UPDATE|DELETE)\b/);
});

test('I12: without the header, with a wrong one, or with CRON_SECRET unset, the route refuses and makes no query; with the right one it runs', async () => {
  const { handleCheckRequest, PATHS_TO_REVALIDATE } = await check();
  const SECRET = 'synthetic-secret-for-this-test-only';
  let queried = 0;
  const revalidated: string[] = [];
  const deps = (over: Record<string, unknown>) => ({
    countOn: true,
    secret: SECRET,
    query: async () => {
      queried++;
      return memoryDb(STATEMENTS).query;
    },
    entries: [],
    now: () => DAY('2026-12-10'),
    check: async () => assert.fail('no entry'),
    revalidate: (p: string) => revalidated.push(p),
    log: () => undefined,
    ...over,
  });
  const STATEMENTS = await statements();
  const url = 'https://typedstandards.org/api/publisher-check';
  for (const [label, headers, over] of [
    ['no header', {}, {}],
    ['a wrong one', { authorization: 'Bearer wrong' }, {}],
    ['the secret without Bearer', { authorization: SECRET }, {}],
    ['CRON_SECRET unset', { authorization: 'Bearer undefined' }, { secret: undefined }],
    ['CRON_SECRET empty', { authorization: 'Bearer ' }, { secret: '' }],
  ] as const) {
    const res = await handleCheckRequest(new Request(url, { headers }), deps(over));
    assert.equal(res.status, 401, label);
    assert.equal(await res.text(), '', label);
  }
  assert.equal(queried, 0, 'no query on a refused request');
  const off = await handleCheckRequest(new Request(url, { headers: { authorization: `Bearer ${SECRET}` } }), deps({ countOn: false }));
  assert.equal(off.status, 404, 'a build without the count');
  assert.equal(queried, 0);
  const ok = await handleCheckRequest(new Request(url, { headers: { authorization: `Bearer ${SECRET}` } }), deps({}));
  assert.equal(ok.status, 200);
  assert.equal(queried, 1);
  assert.deepEqual(revalidated, [...PATHS_TO_REVALIDATE]);
  assert.deepEqual(PATHS_TO_REVALIDATE, ['/publishers', '/usage', '/.well-known/typed-publisher-index.json']);
  const route = source('app/api/publisher-check/route.ts');
  assert.match(route, /secret: process\.env\.CRON_SECRET,/);
  assert.match(route, /export const dynamic = "force-dynamic";/);
  assert.match(route, /countOn: SITE_LOOKUP_COUNT,/);
});
