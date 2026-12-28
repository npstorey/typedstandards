// Which time a verifier may set against `deprecatedAt` (spec §8.3.3): the time of a
// verified RFC 3161 token, or the log's time when the log's own signature over it
// verifies. A time the signer wrote never counts.
//
// Fixture: `rekor-signed-entry.json`, what the public log's reply for one published
// record signs (`__fixtures__/README.md` gives its source); the entry's body and proof are
// the ones the cli's host-served fixture of that record carries.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  ED25519_SPKI_PREFIX,
  verifyKeyTrust,
  verifyRecord,
  type FetchLike,
  type TrustRegistry,
  type VerifyInput,
} from './index.ts';

type Json = Record<string, unknown>;
interface LogEntry {
  body: string;
  integratedTime: number;
  logID: string;
  logIndex: number;
  verification: { inclusionProof: Json & { logIndex: number }; signedEntryTimestamp: string };
}

const read = (path: string): Json => JSON.parse(readFileSync(new URL(path, import.meta.url), 'utf8')) as Json;
const SIGNED = read('./__fixtures__/rekor-signed-entry.json') as { entryId: string; integratedTime: number; logID: string; logIndex: number; signedEntryTimestamp: string };
const PROOFS = read('../../cli/fixtures/host-served/770ed52e2abfc0c7d4626953c9f715c11a50e63bd911fa2bed56b77a76fe0ee7.proofs.json') as {
  rekorEntryId: string;
  rekorEntryBody: string;
  rekorInclusionProof: string;
};
const ENTRY_ID = SIGNED.entryId;
/** The entry as the log's API returns it. */
const ENTRY: LogEntry = {
  body: PROOFS.rekorEntryBody,
  integratedTime: SIGNED.integratedTime,
  logID: SIGNED.logID,
  logIndex: SIGNED.logIndex,
  verification: {
    inclusionProof: JSON.parse(PROOFS.rekorInclusionProof) as LogEntry['verification']['inclusionProof'],
    signedEntryTimestamp: SIGNED.signedEntryTimestamp,
  },
};
/** The envelope hash of the published record the entry was made for. */
const PACKAGE_HASH = '770ed52e2abfc0c7d4626953c9f715c11a50e63bd911fa2bed56b77a76fe0ee7';
const LOG_TIME = ENTRY.integratedTime;

const KID = 'platform:example-key';
// RFC 8032 §7.1 TEST 1's published public key.
const PUBLIC_KEY = Buffer.concat([
  Buffer.from(ED25519_SPKI_PREFIX),
  Buffer.from('d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a', 'hex'),
]).toString('base64');

const deprecatedAt = (value: unknown): TrustRegistry =>
  ({ keys: [{ kid: KID, publicKey: PUBLIC_KEY, status: 'deprecated', activatedAt: '2026-01-01T00:00:00Z', deprecatedAt: value, revokedAt: null }] }) as unknown as TrustRegistry;
const iso = (seconds: number) => new Date(seconds * 1000).toISOString();

const noFetch: FetchLike = async (url) => {
  throw new Error(`no fetch expected, got ${url}`);
};
const serving = (entry: Json): FetchLike => async () => ({
  ok: true,
  status: 200,
  headers: { get: () => null },
  json: async () => ({ [ENTRY_ID]: entry }),
  text: async () => JSON.stringify({ [ENTRY_ID]: entry }),
  arrayBuffer: async () => new ArrayBuffer(0),
});

/** What a view carries for the entry: the proof, and the log's time with its signature. */
const CARRIED = {
  rekorEntryBody: ENTRY.body,
  rekorInclusionProof: JSON.stringify(ENTRY.verification.inclusionProof),
  rekorIntegratedTime: ENTRY.integratedTime,
  rekorSignedEntryTimestamp: ENTRY.verification.signedEntryTimestamp,
  rekorLogIndex: ENTRY.logIndex,
};

const check = (proofs: Json, registry: TrustRegistry = deprecatedAt(iso(LOG_TIME + 1)), fetch: FetchLike = noFetch) =>
  verifyRecord(
    {
      package: null,
      packageHash: PACKAGE_HASH,
      signature: { signature: 'AA==', publicKey: PUBLIC_KEY, algorithm: 'Ed25519ph', kid: KID },
      lifecycle: null,
      ...proofs,
    } as VerifyInput,
    { registry, fetch },
  );

test('the published record and the signed entry are one entry', () => {
  assert.equal(PROOFS.rekorEntryId, ENTRY_ID);
});

test('the log\'s time, with its signature verified, is a proved time; it must be earlier than deprecatedAt', async () => {
  for (const [at, want] of [[LOG_TIME + 1, 'deprecated_valid'], [LOG_TIME, 'deprecated_invalid'], [LOG_TIME - 1, 'deprecated_invalid']] as const) {
    const r = await check(CARRIED, deprecatedAt(iso(at)));
    assert.equal(r.rekorCheck.status, 'included');
    assert.deepEqual(r.rekorTime, { status: 'proved', integratedTime: LOG_TIME });
    assert.equal(r.rekorIntegratedTime, LOG_TIME);
    assert.equal(r.keyTrust?.status, want, String(at - LOG_TIME));
  }
});

test('the signature covers the entry\'s place in the whole log, not the leaf\'s place in one tree', async () => {
  const leaf = ENTRY.verification.inclusionProof.logIndex;
  assert.notEqual(leaf, ENTRY.logIndex);
  const r = await check({ ...CARRIED, rekorLogIndex: leaf });
  assert.equal(r.rekorCheck.status, 'included', 'the proof still holds');
  assert.deepEqual(r.rekorTime, { status: 'not_proved', reason: 'signature_invalid' });
  assert.equal(r.keyTrust?.status, 'deprecated_invalid');
});

test('each of the three fields missing in turn gives no proved time, and says which', async () => {
  for (const field of ['rekorIntegratedTime', 'rekorSignedEntryTimestamp', 'rekorLogIndex'] as const) {
    for (const without of [undefined, null, ...(field === 'rekorSignedEntryTimestamp' ? [''] : [])]) {
      const r = await check({ ...CARRIED, [field]: without });
      assert.deepEqual(r.rekorTime, { status: 'not_proved', reason: 'field_missing', fields: [field] }, `${field}: ${JSON.stringify(without)}`);
      assert.equal(r.rekorIntegratedTime, undefined);
      assert.equal(r.keyTrust?.status, 'deprecated_invalid');
      assert.equal(r.rekorCheck.status, 'included', 'check #8 does not depend on the time');
    }
  }
  const { rekorIntegratedTime: _t, rekorSignedEntryTimestamp: _s, rekorLogIndex: _i, ...noTime } = CARRIED;
  assert.deepEqual((await check(noTime)).rekorTime, { status: 'absent' });
});

test('a field of another type, and a value the log did not sign, give no proved time', async () => {
  for (const change of [
    { rekorIntegratedTime: String(LOG_TIME) },
    { rekorIntegratedTime: LOG_TIME + 0.5 },
    { rekorIntegratedTime: -1 },
    { rekorLogIndex: String(ENTRY.logIndex) },
    { rekorLogIndex: -1 },
    { rekorSignedEntryTimestamp: 7 },
  ]) {
    const r = await check({ ...CARRIED, ...change });
    assert.deepEqual(r.rekorTime, { status: 'not_proved', reason: 'field_malformed', fields: Object.keys(change) }, JSON.stringify(change));
  }
  for (const change of [{ rekorIntegratedTime: LOG_TIME - 1 }, { rekorLogIndex: ENTRY.logIndex + 1 }, { rekorSignedEntryTimestamp: 'AAAA' }, { rekorSignedEntryTimestamp: '!' }]) {
    const r = await check({ ...CARRIED, ...change });
    assert.deepEqual(r.rekorTime, { status: 'not_proved', reason: 'signature_invalid' }, JSON.stringify(change));
    assert.equal(r.keyTrust?.status, 'deprecated_invalid');
  }
});

test('the log\'s time counts only when check #8 is included or matched', async () => {
  const { hashes: _hashes, ...incomplete } = ENTRY.verification.inclusionProof;
  const unconfirmed = await check({ ...CARRIED, rekorInclusionProof: JSON.stringify(incomplete) });
  assert.equal(unconfirmed.rekorCheck.status, 'unconfirmed');
  assert.deepEqual(unconfirmed.rekorTime, { status: 'not_proved', reason: 'entry_not_confirmed' });

  // Another package's hash: the log signed this entry's time, but the entry is not that package's.
  const other = await check({ ...CARRIED, packageHash: 'ab'.repeat(32) });
  assert.equal(other.rekorCheck.status, 'failed');
  assert.deepEqual(other.rekorTime, { status: 'not_proved', reason: 'entry_not_confirmed' });
  assert.equal(other.keyTrust?.status, 'deprecated_invalid');
});

test('an entry fetched from the log gives its time under the same rule', async () => {
  const online = (change: Json = {}, verification: Json = {}) =>
    check({ rekorEntryId: ENTRY_ID }, undefined, serving({ ...ENTRY, ...change, verification: { ...ENTRY.verification, ...verification } }));
  const whole = await online();
  assert.equal(whole.rekorCheck.status, 'included');
  assert.deepEqual(whole.rekorTime, { status: 'proved', integratedTime: LOG_TIME });
  assert.equal(whole.keyTrust?.status, 'deprecated_valid');

  const matched = await online({}, { inclusionProof: undefined });
  assert.equal(matched.rekorCheck.status, 'matched');
  assert.equal(matched.rekorTime.status, 'proved');

  const unsigned = await online({}, { signedEntryTimestamp: undefined });
  assert.deepEqual(unsigned.rekorTime, { status: 'not_proved', reason: 'field_missing', fields: ['rekorSignedEntryTimestamp'] });
  assert.equal(unsigned.keyTrust?.status, 'deprecated_invalid');
  for (const change of [{ integratedTime: LOG_TIME - 60 }, { logID: 'ab'.repeat(32) }]) {
    assert.deepEqual((await online(change)).rekorTime, { status: 'not_proved', reason: 'signature_invalid' }, JSON.stringify(change));
  }
});

test('deprecatedAt is an RFC 3339 date-time with a time of day and an offset', () => {
  const read = (value: unknown, seconds = Date.parse('2026-01-01T00:00:00Z') / 1000) => verifyKeyTrust(PUBLIC_KEY, KID, seconds, deprecatedAt(value)).status;
  for (const value of ['2026-10-20T00:00:00Z', '2026-10-20T00:00:00.000Z', '2026-10-20T00:00:00.123456Z', '2026-10-20T02:00:00+02:00', '2026-10-20t00:00:00z', '2028-02-29T00:00:00Z']) {
    assert.equal(read(value), 'deprecated_valid', value);
  }
  for (const value of ['2026-10-20', '2026-10-20T00:00:00', '2026-10-20T00:00Z', '2026-10-20 00:00:00Z', '20 October 2026', '2026-02-30T00:00:00Z', '2026-13-01T00:00:00Z', '2026-10-20T24:00:00Z', '2026-10-20T00:00:00+0200', '+002026-10-20T00:00:00Z', ' 2026-10-20T00:00:00Z', '', null, undefined, 1792454400, ['2026-10-20T00:00:00Z']]) {
    assert.equal(read(value), 'deprecated_invalid', JSON.stringify(value));
  }
  // The offset is applied: 01:00+02:00 is 23:00Z the day before.
  const noon = (value: string, at: string) => read(value, Date.parse(at) / 1000);
  assert.equal(noon('2026-10-20T01:00:00+02:00', '2026-10-19T22:59:59Z'), 'deprecated_valid');
  assert.equal(noon('2026-10-20T01:00:00+02:00', '2026-10-19T23:00:00Z'), 'deprecated_invalid');
});

test('a timestamp token\'s time and deprecatedAt are compared to the millisecond', async () => {
  const { evaluateKeyTrust } = await import('./index.ts');
  const at = Date.parse('2026-04-16T10:00:00.500Z');
  const status = (value: string) => evaluateKeyTrust({ package: null, publicKey: PUBLIC_KEY, kid: KID, signedBefore: at, registry: deprecatedAt(value) }).status;
  assert.equal(status('2026-04-16T10:00:00.501Z'), 'deprecated_valid');
  assert.equal(status('2026-04-16T10:00:00.500Z'), 'deprecated_invalid');
  assert.equal(status('2026-04-16T10:00:00.250Z'), 'deprecated_invalid');
});

test('of a token\'s time and the log\'s, the earlier one counts', async () => {
  const { provedTimeOf } = await import('./index.ts');
  const log = { rekorTime: { status: 'proved', integratedTime: 2000 }, rfc3161: null } as const;
  const stamp = (genTime: number, verified = true) => ({ verified, genTime }) as never;
  assert.equal(provedTimeOf(log), 2_000_000);
  assert.equal(provedTimeOf({ ...log, rfc3161: stamp(1_999_999) }), 1_999_999);
  assert.equal(provedTimeOf({ ...log, rfc3161: stamp(2_000_001) }), 2_000_000);
  assert.equal(provedTimeOf({ ...log, rfc3161: stamp(1, false) }), 2_000_000);
  assert.equal(provedTimeOf({ rekorTime: { status: 'absent' }, rfc3161: null }), undefined);
});
