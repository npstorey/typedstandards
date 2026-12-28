// A trust registry `validateRegistry` did not pass (spec §8.3.3). A lookup in one with no
// list of keys, or with an entry that is null or undefined, throws MalformedRegistryError,
// from every function that looks a key up. An entry of another wrong shape lists no key.
//
// No fixture: the package and the withdrawal are signed here with a fixed seed.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { ed25519, ed25519ph } from '@noble/curves/ed25519.js';
import {
  ATTESTATION_WITHDRAWS,
  ED25519_SPKI_PREFIX,
  MalformedRegistryError,
  checkSignerIdentity,
  computeEnvelopeHash,
  decidingEntries,
  evaluateKeyTrust,
  validateRegistry,
  verifyKeyTrust,
  verifyLifecycleChain,
  verifyRecord,
  type TrustRegistry,
} from './index.ts';

const SEED: Uint8Array = new Uint8Array(32).fill(7);
const KID = 'platform:example:key-a';
const SIGNER = { bindingTier: 'platform', identifier: 'platform:example', displayName: 'Example' };
const b64 = (b: Uint8Array) => Buffer.from(b).toString('base64');
const PUBLIC_KEY = b64(Uint8Array.from([...ED25519_SPKI_PREFIX, ...ed25519.getPublicKey(SEED)]));
const envelope = (hash: string) => ({ signature: b64(ed25519ph.sign(new TextEncoder().encode(hash), SEED)), publicKey: PUBLIC_KEY, algorithm: 'Ed25519ph', kid: KID });

const pkg = { contentHash: {}, output: 'An answer.', signer: SIGNER, metadata: { createdAt: '2026-01-01T00:00:00Z', signingKeyId: KID } };
const packageHash = computeEnvelopeHash(pkg);
const withdrawal = { type: ATTESTATION_WITHDRAWS, targetNodeId: packageHash, reason: 'r', signer: SIGNER, metadata: { createdAt: '2026-01-02T00:00:00Z' } };
const carried = [{ node: withdrawal, nodeId: computeEnvelopeHash(withdrawal), signature: envelope(computeEnvelopeHash(withdrawal)) }];

const listed = (status: string) => ({ kid: KID, publicKey: PUBLIC_KEY, status, activatedAt: '2025-01-01T00:00:00Z', deprecatedAt: null, revokedAt: null, signerIdentity: SIGNER });
const as = (registry: unknown) => registry as TrustRegistry;

const MALFORMED: Record<string, unknown> = {
  'no keys': {},
  'keys null': { keys: null },
  'keys a string': { keys: 'none' },
  'keys an object': { keys: { 0: listed('active') } },
  'a string': 'none',
  'a null entry': { keys: [null] },
  'an undefined entry': { keys: [undefined] },
  'a null entry beside a listed key': { keys: [listed('active'), null] },
};

const isNamed = (err: unknown): boolean => {
  assert.ok(err instanceof MalformedRegistryError, String(err));
  assert.equal(err.name, 'MalformedRegistryError');
  assert.match(err.message, /validateRegistry/);
  return true;
};

test('each lookup in a registry of no usable form throws MalformedRegistryError, which names validateRegistry', async () => {
  for (const [what, value] of Object.entries(MALFORMED)) {
    const registry = as(value);
    assert.equal(validateRegistry(value), undefined, what);
    for (const kid of [KID, undefined]) {
      assert.throws(() => decidingEntries(registry, PUBLIC_KEY, kid), isNamed, what);
      assert.throws(() => verifyKeyTrust(PUBLIC_KEY, kid, undefined, registry), isNamed, what);
      assert.throws(() => checkSignerIdentity(pkg, kid, registry, PUBLIC_KEY), isNamed, what);
    }
    assert.throws(() => verifyLifecycleChain(carried, packageHash, SIGNER.identifier, { registry, registryProvenance: 'declared-url' }), isNamed, what);
    await assert.rejects(verifyRecord({ package: pkg, packageHash, signature: envelope(packageHash) }, { registry }), isNamed, what);
  }
  assert.throws(() => decidingEntries(as(null), PUBLIC_KEY, KID), isNamed, 'null');
  assert.throws(() => decidingEntries(as(undefined), PUBLIC_KEY, KID), isNamed, 'undefined');
});

test('no registry is not a malformed one: key trust reads registry_unavailable', () => {
  for (const none of [undefined, null]) {
    assert.equal(verifyKeyTrust(PUBLIC_KEY, KID, undefined, none as undefined).status, 'registry_unavailable');
  }
});

test('an entry of another wrong shape lists no key, and an entry beside it still decides', () => {
  for (const entry of [{}, 5, 'x', [], { kid: KID }, { kid: KID, publicKey: 5 }, { kid: KID, publicKey: null }]) {
    const read = (...keys: unknown[]) => verifyKeyTrust(PUBLIC_KEY, KID, undefined, as({ keys })).status;
    assert.equal(read(entry), 'unknown_key', JSON.stringify(entry));
    assert.equal(read(entry, listed('revoked')), 'revoked', JSON.stringify(entry));
    assert.equal(read(listed('active'), entry), 'active', JSON.stringify(entry));
  }
});
