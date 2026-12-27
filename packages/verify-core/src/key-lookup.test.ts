// Which entries of a key document list the envelope's key, what each status gives, and
// what an envelope with no `kid` gives (spec §8.3.3, §9.2 checks #5 and #14).
//
// No fixture: every record is signed in the test with a fixed seed.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { ed25519, ed25519ph } from '@noble/curves/ed25519.js';
import {
  ATTESTATION_WITHDRAWS,
  ED25519_SPKI_PREFIX,
  LEGACY_JSON_CANONICALIZATION,
  computeContentHashSha256,
  computeEnvelopeHash,
  deriveKeyDerivedIdentifier,
  verifyLifecycleChain,
  verifyRecord,
  type FetchLike,
  type TrustRegistry,
  type TrustRegistryProvenance,
} from './index.ts';

type Json = Record<string, unknown>;

const KID = 'platform:example:key-a';
const SIGNER = { bindingTier: 'platform', identifier: 'platform:example', displayName: 'Example' };
const OTHER_SIGNER = { bindingTier: 'platform', identifier: 'platform:another', displayName: 'Another' };
const SEED: Uint8Array = new Uint8Array(32).fill(7);
const OTHER_SEED: Uint8Array = new Uint8Array(32).fill(8);

const b64 = (bytes: Uint8Array): string => Buffer.from(bytes).toString('base64');
const spkiOf = (seed: Uint8Array): string => b64(Uint8Array.from([...ED25519_SPKI_PREFIX, ...ed25519.getPublicKey(seed)]));
const PUBLIC_KEY = spkiOf(SEED);

/** One entry of a key document. The status is any JSON value, as a document can hold. */
const entry = (change: Json = {}): Json => ({
  kid: KID,
  publicKey: PUBLIC_KEY,
  status: 'active',
  activatedAt: '2026-01-01T00:00:00.000Z',
  deprecatedAt: null,
  revokedAt: null,
  signerIdentity: SIGNER,
  ...change,
});
const documentOf = (...keys: Json[]): TrustRegistry => ({ keys }) as unknown as TrustRegistry;

const noFetch: FetchLike = async (url) => {
  throw new Error(`no fetch expected, got ${url}`);
};

const sign = (hash: string, kid?: string) => ({
  signature: b64(ed25519ph.sign(new TextEncoder().encode(hash), SEED)),
  publicKey: PUBLIC_KEY,
  algorithm: 'Ed25519ph',
  ...(kid !== undefined ? { kid } : {}),
});

/** A v0.1 node, whose `contentHash` is an object; or a pre-v0.1 one, with none. */
function nodeOf(signer: Json, change: Json = {}, preV01 = false): Json {
  const base: Json = {
    metadata: { schemaVersion: '0.1.0', packageId: '00000000-0000-4000-8000-00000000000b', createdAt: '2026-06-02T00:00:00.000Z' },
    type: 'content/analysis/v1',
    signer,
    contentCanonicalization: LEGACY_JSON_CANONICALIZATION,
    output: 'The answer is 42.',
    ...change,
  };
  return preV01 ? base : { ...base, contentHash: { sha256: computeContentHashSha256(base, LEGACY_JSON_CANONICALIZATION) } };
}

interface Options {
  registry?: TrustRegistry;
  kid?: string;
  signer?: Json;
  preV01?: boolean;
  provenance?: TrustRegistryProvenance;
}

async function check({ registry, kid, signer = SIGNER, preV01, provenance = 'declared-url' }: Options) {
  const node = nodeOf(signer, {}, preV01);
  const packageHash = computeEnvelopeHash(node);
  const r = await verifyRecord(
    { package: node, packageHash, signature: sign(packageHash, kid), rekorEntryId: null, lifecycle: null },
    { registry, registryProvenance: provenance, fetch: noFetch },
  );
  assert.equal(r.signatureValid, true, 'the signature is good for its key');
  return r;
}
const statusOf = async (options: Options) => (await check(options)).keyTrust?.status;
const listedAs = (...changes: Json[]) => statusOf({ kid: KID, registry: documentOf(...changes.map((c) => entry(c))) });

test('an entry lists the key when its kid is the same text and its publicKey decodes to the same bytes', async () => {
  assert.equal(await listedAs({}), 'active');
  // The last character before `=` holds two bits that belong to no byte.
  const at = PUBLIC_KEY.length - 2;
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  const respelled = `${PUBLIC_KEY.slice(0, at)}${alphabet[alphabet.indexOf(PUBLIC_KEY[at]!) ^ 1]}=`;
  assert.notEqual(respelled, PUBLIC_KEY);
  assert.deepEqual(Buffer.from(respelled, 'base64'), Buffer.from(PUBLIC_KEY, 'base64'));
  assert.equal(await listedAs({ publicKey: respelled }), 'active');

  assert.equal(await listedAs({ publicKey: spkiOf(OTHER_SEED) }), 'unknown_key', 'another key under the kid');
  assert.equal(await listedAs({ publicKey: `${PUBLIC_KEY}\n` }), 'unknown_key', 'a key that is not in the stated form');
  for (const kid of [KID.toUpperCase(), `${KID} `, '']) assert.equal(await listedAs({ kid }), 'unknown_key', JSON.stringify(kid));
});

test('a document that does not list the key gives unknown_key, with a kid and without one', async () => {
  for (const registry of [documentOf(), documentOf(entry({ kid: 'platform:example:key-b', publicKey: spkiOf(OTHER_SEED) }))]) {
    assert.equal(await statusOf({ kid: KID, registry }), 'unknown_key');
    assert.equal(await statusOf({ registry }), 'unknown_key');
  }
});

test('a status that is not active, deprecated or revoked, spelled so, gives unknown_status', async () => {
  for (const status of ['Active', 'REVOKED', 'retired', 'active ', '', null, true, 7, ['active'], { active: true }]) {
    const { keyTrust } = await check({ kid: KID, registry: documentOf(entry({ status })) });
    assert.deepEqual([keyTrust?.status, keyTrust?.verified], ['unknown_status', false], JSON.stringify(status));
  }
  const { status: _status, ...none } = entry();
  assert.equal(await statusOf({ kid: KID, registry: documentOf(none) }), 'unknown_status');
  assert.equal(await listedAs({ status: 'active' }), 'active', 'control');
});

test('of several entries for the key the most restrictive decides, in any order', async () => {
  const active = {};
  const deprecated = { status: 'deprecated', deprecatedAt: '2026-06-01T00:00:00.000Z' };
  const undefinedStatus = { status: 'retired' };
  const revoked = { status: 'revoked' };
  const cases: Array<[Json[], string]> = [
    [[active, active], 'active'],
    [[active, deprecated], 'deprecated_invalid'],
    [[active, undefinedStatus], 'unknown_status'],
    [[deprecated, undefinedStatus], 'unknown_status'],
    [[active, revoked], 'revoked'],
    [[active, deprecated, undefinedStatus, revoked], 'revoked'],
  ];
  for (const [entries, want] of cases) {
    assert.equal(await listedAs(...entries), want);
    assert.equal(await listedAs(...[...entries].reverse()), want, 'reversed');
  }
  // An entry for another key says nothing about this one.
  assert.equal(await listedAs({}, { ...revoked, publicKey: spkiOf(OTHER_SEED) }), 'active');
});

test('of several deprecated entries the earliest date decides, and a date that is not one rejects', async () => {
  const { verifyKeyTrust } = await import('./index.ts');
  const deprecated = (deprecatedAt: unknown) => entry({ status: 'deprecated', deprecatedAt });
  const early = deprecated('2026-03-01T00:00:00.000Z');
  const late = deprecated('2026-09-01T00:00:00.000Z');
  const between = Date.parse('2026-06-01T00:00:00.000Z') / 1000;
  const read = (...keys: Json[]) => verifyKeyTrust(PUBLIC_KEY, KID, between, documentOf(...keys)).status;
  assert.equal(read(late), 'deprecated_valid');
  for (const keys of [[early, late], [late, early]]) assert.equal(read(...keys), 'deprecated_invalid');
  for (const invalid of [null, 'last week', '']) {
    for (const keys of [[deprecated(invalid), late], [late, deprecated(invalid)]]) assert.equal(read(...keys), 'deprecated_invalid', JSON.stringify(invalid));
  }
});

test('an envelope with no kid is looked up by its key alone, and the status it finds applies', async () => {
  const at = (change: Json) => statusOf({ registry: documentOf(entry({ kid: 'platform:example:any', ...change })) });
  assert.equal(await at({}), 'active');
  assert.equal(await at({ status: 'revoked' }), 'revoked');
  assert.equal(await at({ status: 'retired' }), 'unknown_status');
  assert.equal(await at({ status: 'deprecated', deprecatedAt: '2026-06-01T00:00:00.000Z' }), 'deprecated_invalid');
});

test('an envelope with no kid whose key is not listed: legacy_embedded before v0.1, and not after', async () => {
  const unlisted = documentOf(entry({ publicKey: spkiOf(OTHER_SEED) }));
  assert.equal(await statusOf({ preV01: true, registry: unlisted }), 'legacy_embedded');
  assert.equal(await statusOf({ preV01: true }), 'legacy_embedded');
  assert.equal(await statusOf({ registry: unlisted }), 'unknown_key');
  assert.equal(await statusOf({}), 'registry_unavailable');
  assert.equal(await statusOf({ preV01: true, registry: documentOf(entry({ status: 'revoked' })) }), 'revoked', 'a listed key takes its status');
  assert.equal(await statusOf({ preV01: true, kid: KID, registry: unlisted }), 'unknown_key', 'with a kid, the age decides nothing');
});

test('a signer whose identifier is derived from its key: unknown_status lowers, and an unlisted key is never unknown_key', async () => {
  const identifier = deriveKeyDerivedIdentifier(PUBLIC_KEY);
  const selfCertified = { bindingTier: 'pseudonymous', identifier, displayName: 'A key' };
  const otherTier = { ...selfCertified, bindingTier: 'platform' };
  const listed = (status: string) => documentOf(entry({ status, signerIdentity: selfCertified }));
  for (const provenance of ['bundle', 'declared-url'] as const) {
    for (const signer of [selfCertified, otherTier]) {
      assert.equal(await statusOf({ kid: KID, signer, provenance, registry: listed('retired') }), 'unknown_status', `${provenance}/${signer.bindingTier}`);
    }
    assert.equal(await statusOf({ kid: KID, signer: selfCertified, provenance, registry: documentOf() }), 'self_certified', provenance);
    assert.equal(await statusOf({ kid: KID, signer: otherTier, provenance, registry: documentOf() }), 'registry_unavailable', provenance);
    assert.equal(await statusOf({ signer: otherTier, provenance, registry: documentOf() }), 'legacy_embedded', provenance);
  }
});

test('check #14 reads the entry check #5 found: the kid with another key names nobody', async () => {
  const other = entry({ publicKey: spkiOf(OTHER_SEED), signerIdentity: OTHER_SIGNER });
  const identityOf = async (registry: TrustRegistry, kid?: string) => (await check({ registry, kid })).signerIdentity?.status;
  assert.equal(await identityOf(documentOf(other), KID), 'no_registry_identity');
  assert.equal(await identityOf(documentOf(other, entry()), KID), 'ok');
  assert.equal(await identityOf(documentOf(entry(), other), KID), 'ok');
  assert.equal(await identityOf(documentOf(entry({ signerIdentity: OTHER_SIGNER })), KID), 'signer_identity_mismatch');
  assert.equal(await identityOf(documentOf(entry())), 'ok', 'found by the key alone');
  assert.equal(await identityOf(documentOf(entry({ signerIdentity: OTHER_SIGNER }))), 'signer_identity_mismatch', 'found by the key alone');
});

test('check #14: two entries for the key that record two identities are a mismatch, in either order', async () => {
  const entries = [entry(), entry({ signerIdentity: OTHER_SIGNER })];
  for (const keys of [entries, [...entries].reverse()]) {
    assert.equal((await check({ kid: KID, registry: documentOf(...keys) })).signerIdentity?.status, 'signer_identity_mismatch');
  }
});

test('an attestation is bound by the entry for its own key, wherever that entry stands', () => {
  const target = 'e'.repeat(64);
  const node = nodeOf(SIGNER, { type: ATTESTATION_WITHDRAWS, targetNodeId: target, reason: 'a stated reason', output: undefined });
  delete node['output'];
  const nodeId = computeEnvelopeHash(node);
  const statusUnder = (...keys: Json[]) =>
    verifyLifecycleChain([{ node, nodeId, signature: sign(nodeId, KID) }], target, SIGNER.identifier, { registry: documentOf(...keys), registryProvenance: 'declared-url' }).status;
  const other = entry({ publicKey: spkiOf(OTHER_SEED), signerIdentity: OTHER_SIGNER });
  assert.equal(statusUnder(entry()), 'withdrawn');
  assert.equal(statusUnder(other, entry()), 'withdrawn');
  assert.equal(statusUnder(entry({ status: 'retired' })), 'active');
  assert.equal(statusUnder(other), 'active');
});
