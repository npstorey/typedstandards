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
  evaluateKeyTrust,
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
    assert.equal(await statusOf({ signer: otherTier, provenance, registry: documentOf() }), 'registry_unavailable', provenance);
  }
});

// --- a key-derived signer and an envelope with no `kid` ---------------------

const DERIVED = { bindingTier: 'pseudonymous', identifier: deriveKeyDerivedIdentifier(PUBLIC_KEY), displayName: 'A key' };
const DERIVED_FROM_ANOTHER = { ...DERIVED, identifier: deriveKeyDerivedIdentifier(spkiOf(OTHER_SEED)) };
const DEPRECATION = '2026-06-01T00:00:00.000Z';
const BEFORE_IT = Date.parse('2026-05-01T00:00:00.000Z');

/** What each entry gives from the declared address; a bundle's counts only when `lowers`. */
const ENTRIES: Array<{ what: string; change: Json; signedBefore?: number; gives: string; lowers: boolean }> = [
  { what: 'revoked', change: { status: 'revoked' }, gives: 'revoked', lowers: true },
  { what: 'deprecated, no proved time', change: { status: 'deprecated', deprecatedAt: DEPRECATION }, gives: 'deprecated_invalid', lowers: true },
  { what: 'deprecated, a proved time before it', change: { status: 'deprecated', deprecatedAt: DEPRECATION }, signedBefore: BEFORE_IT, gives: 'deprecated_valid', lowers: false },
  { what: 'an undefined status', change: { status: 'retired' }, gives: 'unknown_status', lowers: true },
  { what: 'active', change: {}, gives: 'active', lowers: false },
];

/** The signers, and what the envelope alone gives each: for a v0.1 package, and before it. */
const DERIVED_SIGNERS: Array<{ who: string; signer: Json; alone: [string, string] }> = [
  { who: 'pseudonymous', signer: DERIVED, alone: ['self_certified', 'self_certified'] },
  { who: 'a higher tier', signer: { ...DERIVED, bindingTier: 'platform' }, alone: ['registry_unavailable', 'legacy_embedded'] },
  { who: 'pseudonymous, another key', signer: DERIVED_FROM_ANOTHER, alone: ['registry_unavailable', 'legacy_embedded'] },
  { who: 'a higher tier, another key', signer: { ...DERIVED_FROM_ANOTHER, bindingTier: 'platform' }, alone: ['registry_unavailable', 'legacy_embedded'] },
];

for (const { who, signer, alone } of DERIVED_SIGNERS) {
  for (const [form, preV01] of [['v0.1', false], ['pre-v0.1', true]] as const) {
    const pkg = nodeOf(signer, {}, preV01);
    const envelopeAlone = { status: alone[preV01 ? 1 : 0], verified: false };

    test(`a key-derived signer with no kid (${who}, ${form}): a listed key takes the status its entry gives`, () => {
      for (const { what, change, signedBefore, gives, lowers } of ENTRIES) {
        const registry = documentOf(entry({ kid: 'platform:example:any', ...change }));
        const read = (registryProvenance?: TrustRegistryProvenance) =>
          evaluateKeyTrust({ package: pkg, publicKey: PUBLIC_KEY, registry, ...(signedBefore !== undefined ? { signedBefore } : {}), ...(registryProvenance ? { registryProvenance } : {}) });
        const declared = read('declared-url');
        assert.deepEqual([declared.status, declared.verified], [gives, gives === 'active' || gives === 'deprecated_valid'], what);
        for (const provenance of ['bundle', undefined] as const) {
          // An answer that is not used leaves what the envelope alone gives, with no `kid`.
          if (lowers) assert.equal(read(provenance).status, gives, `${what}, ${provenance}`);
          else assert.deepEqual(read(provenance), envelopeAlone, `${what}, ${provenance}`);
        }
      }
    });

    test(`a key-derived signer with no kid (${who}, ${form}): an unlisted key, and no document`, () => {
      const unlisted = documentOf(entry({ publicKey: spkiOf(OTHER_SEED), status: 'revoked' }));
      for (const registry of [documentOf(), unlisted, undefined]) {
        for (const registryProvenance of ['declared-url', 'bundle'] as const) {
          assert.deepEqual(evaluateKeyTrust({ package: pkg, publicKey: PUBLIC_KEY, ...(registry ? { registry, registryProvenance } : {}) }), envelopeAlone);
        }
      }
    });
  }
}

test('a key-derived signer with no kid: verifyRecord reads the entry, and check #14 the identity in it', async () => {
  const listed = (change: Json = {}) => documentOf(entry({ kid: 'platform:example:any', signerIdentity: DERIVED, ...change }));
  for (const provenance of ['declared-url', 'bundle'] as const) {
    const revoked = await check({ signer: DERIVED, provenance, registry: listed({ status: 'revoked' }) });
    assert.equal(revoked.keyTrust?.status, 'revoked', provenance);
    assert.equal(revoked.signerIdentity?.status, 'key_derived_match', provenance);

    const own = await check({ signer: DERIVED, provenance, registry: listed() });
    assert.equal(own.keyTrust?.status, provenance === 'bundle' ? 'self_certified' : 'active');
    assert.deepEqual(own.signerIdentity, { status: 'key_derived_match', claimed: DERIVED.identifier, derived: DERIVED.identifier, registered: DERIVED.identifier });

    const other = await check({ signer: DERIVED, provenance, registry: listed({ signerIdentity: OTHER_SIGNER }) });
    assert.deepEqual(other.signerIdentity, { status: 'signer_identity_mismatch', claimed: DERIVED.identifier, registered: OTHER_SIGNER.identifier });
  }
});

test('an attestation by a key-derived signer with no kid is bound by derivation, whatever a document lists', () => {
  const target = 'e'.repeat(64);
  const node = nodeOf(DERIVED, { type: ATTESTATION_WITHDRAWS, targetNodeId: target, reason: 'a stated reason', output: undefined });
  delete node['output'];
  const nodeId = computeEnvelopeHash(node);
  for (const registry of [undefined, documentOf(), documentOf(entry()), documentOf(entry({ signerIdentity: OTHER_SIGNER, status: 'revoked' }))]) {
    for (const registryProvenance of ['declared-url', 'bundle'] as const) {
      const r = verifyLifecycleChain([{ node, nodeId, signature: sign(nodeId) }], target, DERIVED.identifier, { ...(registry ? { registry, registryProvenance } : {}) });
      assert.equal(r.status, 'withdrawn');
    }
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

// Spec §8.3.1: `kid` is optional. Missing, null and "" say that the envelope has none; any
// other value is the envelope's `kid`, and one that is no string is in no key document.
test('a missing, null or empty kid is no kid; any other value is one', async () => {
  const node = nodeOf(SIGNER, { metadata: { createdAt: '2026-06-02T00:00:00.000Z', signingKeyId: KID } });
  const packageHash = computeEnvelopeHash(node);
  const read = async (signature: object) => {
    const r = await verifyRecord(
      { package: node, packageHash, signature: signature as { signature: string; publicKey: string } },
      { registry: documentOf(entry()), registryProvenance: 'declared-url', fetch: noFetch },
    );
    return { five: r.keyTrust?.status, six: r.signingKeyIdConsistency?.status, fourteen: r.signerIdentity?.status, kid: r.kid as unknown };
  };
  const envelope = sign(packageHash);
  const none = { five: 'active', six: 'kid_absent', fourteen: 'ok', kid: undefined };
  assert.deepEqual(await read(envelope), none, 'missing');
  for (const kid of [undefined, null, '']) assert.deepEqual(await read({ ...envelope, kid }), none, JSON.stringify(kid));
  assert.deepEqual(await read({ ...envelope, kid: KID }), { five: 'active', six: 'ok', fourteen: 'ok', kid: KID });
  for (const kid of [0, false, 5, true, {}, [], ' ']) {
    const other = { five: 'unknown_key', six: 'signingKeyId_mismatch', fourteen: 'no_registry_identity', kid };
    assert.deepEqual(await read({ ...envelope, kid }), other, JSON.stringify(kid));
  }
});

test('the same rule reads the kid of a record signed before v0.1, and of evaluateKeyTrust\'s caller', () => {
  const node = nodeOf(SIGNER, {}, true);
  const read = (kid: unknown) => evaluateKeyTrust({ package: node, publicKey: PUBLIC_KEY, kid: kid as string, registry: documentOf() }).status;
  for (const kid of [undefined, null, '']) assert.equal(read(kid), 'legacy_embedded', JSON.stringify(kid));
  for (const kid of [0, false, 5, KID]) assert.equal(read(kid), 'unknown_key', JSON.stringify(kid));
});
