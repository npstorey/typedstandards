// The times that bound the signing time in check #5 (spec §9.2), through `verifyRecord`.
//
// The rule: a time bounds the signing time only when its own check holds for this
// record. The time of a transparency-log entry counts, and is returned as
// `rekorIntegratedTime`, only when the entry records this package's hash (check #8,
// `rekorVerified`) and the log's own signature over the time verifies
// (`rekor-time.test.ts` holds the cases where it does). The time of an RFC 3161 token counts only when the token
// verifies for this package's hash (check #7, `rfc3161.verified`). `rekorDetails`
// names the entry the record cites in either case, so a reader can open it.
//
// The token is the captured `__fixtures__/rfc3161-token-highs.json` (its
// `_provenance` gives the capture; its time is 2026-04-16). The log entries are
// synthetic, with no signature over their time, in the shape `table-lookups-own-rows.test.ts` uses, served by an
// injected fetcher. Nothing here reaches the network.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { ED25519_SPKI_PREFIX, rekorHashForPackage, verifyRecord, type FetchLike, type TrustRegistry } from './index.ts';

const token = JSON.parse(
  readFileSync(new URL('./__fixtures__/rfc3161-token-highs.json', import.meta.url), 'utf8'),
) as { tokenB64: string; expectedHashHex: string };

const PACKAGE_HASH = token.expectedHashHex;
const OTHER_HASH = 'ab'.repeat(32);
const ENTRY_ID = 'c0ffee0000000000aa';
const LOG_INDEX = 7;
const DETAILS = { logIndex: LOG_INDEX, logEntryUrl: `https://search.sigstore.dev/?logIndex=${LOG_INDEX}` };

const seconds = (iso: string): number => Date.parse(iso) / 1000;
const MARCH = seconds('2026-03-01T00:00:00.000Z');
const TOKEN_DAY = '2026-04-16';

const KID = 'platform:example-key';
// RFC 8032 §7.1 TEST 1's published public key.
const PUBLIC_KEY = Buffer.concat([
  Buffer.from(ED25519_SPKI_PREFIX),
  Buffer.from('d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a', 'hex'),
]).toString('base64');

function registryWith(deprecatedAt: string): TrustRegistry {
  return {
    keys: [
      {
        kid: KID,
        publicKey: PUBLIC_KEY,
        status: 'deprecated',
        activatedAt: '2026-01-01T00:00:00.000Z',
        deprecatedAt,
        revokedAt: null,
        signerIdentity: { bindingTier: 'platform', identifier: 'platform:example', displayName: 'Example' },
      },
    ],
  };
}

/** Serves one log entry that records `packageHash`, with the given time. */
function logServing(packageHash: string, integratedTime: number): FetchLike {
  const body = Buffer.from(
    JSON.stringify({ kind: 'hashedrekord', apiVersion: '0.0.1', spec: { data: { hash: { algorithm: 'sha512', value: rekorHashForPackage(packageHash) } } } }),
  ).toString('base64');
  const response = { [ENTRY_ID]: { body, logIndex: LOG_INDEX, integratedTime } };
  return async (url) => {
    assert.ok(url.endsWith(`/entries/${ENTRY_ID}`), `unexpected fetch of ${url}`);
    return {
      ok: true,
      status: 200,
      headers: { get: () => null },
      json: async () => response,
      text: async () => JSON.stringify(response),
      arrayBuffer: async () => new ArrayBuffer(0),
    };
  };
}

const noFetch: FetchLike = async (url) => {
  throw new Error(`no fetch expected, got ${url}`);
};

function check(options: {
  deprecatedAt: string;
  packageHash?: string;
  log?: FetchLike;
  rfc3161Timestamp?: string;
}) {
  const { deprecatedAt, packageHash = PACKAGE_HASH, log, rfc3161Timestamp } = options;
  return verifyRecord(
    {
      package: null,
      packageHash,
      signature: { signature: 'AA==', publicKey: PUBLIC_KEY, algorithm: 'Ed25519ph', kid: KID },
      rfc3161Timestamp,
      rekorEntryId: log ? ENTRY_ID : null,
      lifecycle: null,
    },
    { registry: registryWith(deprecatedAt), fetch: log ?? noFetch },
  );
}

test('check #5: a log time with no signature over it does not bound the signing time, though the entry records this package’s hash', async () => {
  const r = await check({ deprecatedAt: '2026-05-01T00:00:00.000Z', log: logServing(PACKAGE_HASH, MARCH) });
  assert.equal(r.rekorVerified, true);
  assert.deepEqual(r.rekorDetails, DETAILS);
  assert.equal(r.rekorCheck.status, 'matched');
  assert.deepEqual(r.rekorTime, { status: 'not_proved', reason: 'field_missing', fields: ['rekorSignedEntryTimestamp'] });
  assert.equal(Object.hasOwn(r, 'rekorIntegratedTime'), false);
  assert.equal(r.keyTrust?.status, 'deprecated_invalid');
  assert.equal(r.keyTrust?.verified, false);
});

test('check #5: the time of a log entry bounds the signing time only when the entry records this package’s hash', async () => {
  const r = await check({ deprecatedAt: '2026-05-01T00:00:00.000Z', log: logServing(OTHER_HASH, MARCH) });
  assert.equal(r.rekorVerified, false);
  assert.equal(r.keyTrust?.status, 'deprecated_invalid');
  assert.equal(r.keyTrust?.verified, false);
});

test('verifyRecord returns no rekorIntegratedTime for an entry of another package, and rekorDetails either way', async () => {
  const r = await check({ deprecatedAt: '2026-05-01T00:00:00.000Z', log: logServing(OTHER_HASH, MARCH) });
  assert.equal(r.rekorVerified, false);
  assert.deepEqual(r.rekorDetails, DETAILS);
  assert.equal(Object.hasOwn(r, 'rekorIntegratedTime'), false);
});

test('check #5: a verified RFC 3161 time bounds the signing time whether or not the log entry’s time counts', async () => {
  const log = logServing(OTHER_HASH, MARCH);
  // Deprecated before the token's time, then after it: the token's time decides both.
  const before = await check({ deprecatedAt: '2026-04-10T00:00:00.000Z', log, rfc3161Timestamp: token.tokenB64 });
  assert.equal(before.rfc3161?.verified, true);
  assert.equal(new Date(before.rfc3161?.genTime ?? 0).toISOString().slice(0, 10), TOKEN_DAY);
  assert.equal(before.keyTrust?.status, 'deprecated_invalid');
  const after = await check({ deprecatedAt: '2026-05-01T00:00:00.000Z', log, rfc3161Timestamp: token.tokenB64 });
  assert.equal(after.rfc3161?.verified, true);
  assert.equal(after.keyTrust?.status, 'deprecated_valid');
});

test('check #5: an RFC 3161 time bounds the signing time only when the token is over this package’s hash', async () => {
  const r = await check({
    deprecatedAt: '2026-05-01T00:00:00.000Z',
    packageHash: OTHER_HASH,
    rfc3161Timestamp: token.tokenB64,
  });
  assert.equal(r.rfc3161?.verified, false);
  assert.equal(r.rfc3161?.reason, 'imprint_mismatch');
  assert.equal(r.keyTrust?.status, 'deprecated_invalid');
  assert.equal(r.keyTrust?.verified, false);
});

test('check #5: an RFC 3161 time bounds the signing time only when the token’s signature verifies', async () => {
  const raw = Buffer.from(token.tokenB64, 'base64');
  raw[raw.length - 1] = (raw[raw.length - 1] ?? 0) ^ 0xff; // the last byte is the token signature's
  const r = await check({ deprecatedAt: '2026-05-01T00:00:00.000Z', rfc3161Timestamp: raw.toString('base64') });
  assert.equal(r.rfc3161?.verified, false);
  assert.equal(r.rfc3161?.reason, 'signature_invalid');
  assert.equal(r.keyTrust?.status, 'deprecated_invalid');
  assert.equal(r.keyTrust?.verified, false);
});
