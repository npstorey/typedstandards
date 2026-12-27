// Checks #5 and #14 against a trust registry (spec §8.3.3, §9.2):
//   - an entry speaks for its (kid, publicKey) pair, and for no other key under the kid;
//   - a revoked key is never trusted, whether or not the entry gives a date;
//   - a deprecated key is trusted only for a signing time that is proven and earlier
//     than `deprecatedAt`;
//   - `signer.identifier` equals the registered identifier in full.
//
// No fixture: every record and attestation is signed in the test with a fixed seed.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { ed25519, ed25519ph } from '@noble/curves/ed25519.js';
import {
  ATTESTATION_WITHDRAWS,
  ED25519_SPKI_PREFIX,
  LEGACY_JSON_CANONICALIZATION,
  computeContentHashSha256,
  computeEnvelopeHash,
  validateRegistry,
  verifyKeyTrust,
  verifyLifecycleChain,
  verifyRecord,
  type FetchLike,
  type TrustRegistry,
  type TrustRegistryKey,
} from './index.ts';

const KID = 'platform:example:key-a';
const SIGNER = { bindingTier: 'platform', identifier: 'platform:example', displayName: 'Example' };
const SEED: Uint8Array = new Uint8Array(32).fill(7);
const OTHER_SEED: Uint8Array = new Uint8Array(32).fill(8);
const ACTIVATED_AT = '2026-01-01T00:00:00.000Z';
const DEPRECATED_AT = '2026-06-01T00:00:00.000Z';

const b64 = (bytes: Uint8Array): string => Buffer.from(bytes).toString('base64');
const spkiOf = (seed: Uint8Array): string => b64(Uint8Array.from([...ED25519_SPKI_PREFIX, ...ed25519.getPublicKey(seed)]));
const PUBLIC_KEY = spkiOf(SEED);

const registryWith = (change: Partial<TrustRegistryKey> = {}): TrustRegistry => ({
  keys: [{ kid: KID, publicKey: PUBLIC_KEY, status: 'active', activatedAt: ACTIVATED_AT, deprecatedAt: null, revokedAt: null, signerIdentity: SIGNER, ...change }],
});

const sign = (hash: string, seed = SEED) => ({
  signature: b64(ed25519ph.sign(new TextEncoder().encode(hash), seed)),
  publicKey: spkiOf(seed),
  algorithm: 'Ed25519ph',
  kid: KID,
});

const noFetch: FetchLike = async (url) => {
  throw new Error(`no fetch expected, got ${url}`);
};

/** A signed record, or a signed withdrawal when `targetNodeId` is given. */
function signedNode(signer: typeof SIGNER, seed = SEED, targetNodeId?: string) {
  const base: Record<string, unknown> = {
    metadata: { schemaVersion: '0.1.0', packageId: '00000000-0000-4000-8000-00000000000b', createdAt: '2026-06-02T00:00:00.000Z', signingKeyId: KID },
    type: targetNodeId === undefined ? 'content/analysis/v1' : ATTESTATION_WITHDRAWS,
    signer,
    contentCanonicalization: LEGACY_JSON_CANONICALIZATION,
    ...(targetNodeId === undefined ? { output: 'The answer is 42.' } : { targetNodeId, reason: 'a stated reason' }),
  };
  const node = { ...base, contentHash: { sha256: computeContentHashSha256(base, LEGACY_JSON_CANONICALIZATION) } };
  const nodeId = computeEnvelopeHash(node);
  return { node, nodeId, signature: sign(nodeId, seed) };
}

function verifyUnder(registry: TrustRegistry, options: { signer?: typeof SIGNER; seed?: Uint8Array } = {}) {
  const { node, nodeId, signature } = signedNode(options.signer ?? SIGNER, options.seed);
  return verifyRecord(
    { package: node, packageHash: nodeId, signature, rekorEntryId: null, lifecycle: null },
    { registry, registryProvenance: 'declared-url', fetch: noFetch },
  );
}

const TARGET = 'e'.repeat(64);
const lifecycleUnder = (registry: TrustRegistry, signer = SIGNER) =>
  verifyLifecycleChain([signedNode(signer, SEED, TARGET)], TARGET, signer.identifier, { registry, registryProvenance: 'declared-url' });

test('check #5: a registry entry speaks for its own key, and another key under the same kid is unknown_key', async () => {
  const listed = await verifyUnder(registryWith());
  assert.equal(listed.signatureValid, true);
  assert.equal(listed.keyTrust?.status, 'active');

  const other = await verifyUnder(registryWith(), { seed: OTHER_SEED });
  assert.equal(other.signatureValid, true, 'the signature is good for the key that made it');
  assert.deepEqual(other.keyTrust, { status: 'unknown_key', verified: false, kid: KID });
});

test('check #5: a key whose status is revoked reads revoked when the entry gives no date', async () => {
  for (const revokedAt of [null, undefined, '']) {
    const registry = validateRegistry(JSON.parse(JSON.stringify({ keys: [{ ...registryWith().keys[0], status: 'revoked', revokedAt }] })));
    assert.ok(registry, 'the document is a registry');
    const trust = verifyKeyTrust(PUBLIC_KEY, KID, undefined, registry);
    assert.equal(trust.status, 'revoked', JSON.stringify(revokedAt));
    assert.equal(trust.verified, false);
    const r = await verifyUnder(registry);
    assert.equal(r.signatureValid, true);
    assert.equal(r.keyTrust?.status, 'revoked');
  }
});

test('check #5: a deprecated key with no proven signing time reads deprecated_invalid, and binds no attestation', async () => {
  const registry = registryWith({ status: 'deprecated', deprecatedAt: DEPRECATED_AT });
  const r = await verifyUnder(registry);
  assert.equal(r.signatureValid, true);
  assert.deepEqual(r.keyTrust, { status: 'deprecated_invalid', verified: false, kid: KID, activatedAt: ACTIVATED_AT, deprecatedAt: DEPRECATED_AT });

  assert.equal(lifecycleUnder(registryWith()).status, 'withdrawn', 'control: the node binds while the key is active');
  const chain = lifecycleUnder(registry);
  assert.equal(chain.chain[0]?.keyBound, false);
  assert.equal(chain.status, 'active');
});

test('check #5: a deprecated key is trusted for a signing time before deprecatedAt, and not at that instant', () => {
  const registry = registryWith({ status: 'deprecated', deprecatedAt: DEPRECATED_AT });
  const at = Date.parse(DEPRECATED_AT) / 1000;
  const before = verifyKeyTrust(PUBLIC_KEY, KID, at - 1, registry);
  assert.deepEqual([before.status, before.verified], ['deprecated_valid', true]);
  const same = verifyKeyTrust(PUBLIC_KEY, KID, at, registry);
  assert.deepEqual([same.status, same.verified], ['deprecated_invalid', false]);
});

test('check #14: an identifier that extends the registered one is signer_identity_mismatch, and binds no attestation', async () => {
  const signer = { ...SIGNER, identifier: 'platform:example-press' };
  const r = await verifyUnder(registryWith(), { signer });
  assert.equal(r.signatureValid, true);
  assert.equal(r.keyTrust?.status, 'active');
  assert.deepEqual(r.signerIdentity, { status: 'signer_identity_mismatch', claimed: 'platform:example-press', registered: 'platform:example' });

  const chain = lifecycleUnder(registryWith(), signer);
  assert.equal(chain.chain[0]?.keyBound, false);
  assert.equal(chain.status, 'active');
});
