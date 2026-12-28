// Check #10 counts a lifecycle event by the record's signer, and the record's signer
// is the one its signed package names (specification §8.8.1). With no package at hand,
// an event counts when the key that signed the record signed it (§8.10.1). The view's
// top-level `signer` is the host's copy, and it is not read for this.
//
// Run through the /verify page's own flow in bundle mode, offline. Each bundle is
// minted here with throwaway keys; nothing is captured.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign as nodeSign } from 'node:crypto';
import { deriveKeyDerivedIdentifier, recomputePackageHash } from '@typedstandards/verify-core';
import { presentVerification, resolveInput, verifyResolved } from './verify-flow.ts';

interface Party {
  signer: { bindingTier: string; identifier: string; displayName: string };
  sign(hashHex: string): { algorithm: string; publicKey: string; signature: string; kid: string };
}

/** A party with its own key: named by `identifier`, or by the identifier its key derives. */
function party(displayName: string, identifier?: string): Party {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const spki = Buffer.from(publicKey.export({ type: 'spki', format: 'der' })).toString('base64');
  const id = identifier ?? deriveKeyDerivedIdentifier(spki);
  return {
    signer: { bindingTier: identifier ? 'platform' : 'pseudonymous', identifier: id, displayName },
    sign: (hashHex) => ({
      algorithm: 'Ed25519',
      publicKey: spki,
      signature: Buffer.from(nodeSign(null, Buffer.from(hashHex, 'utf8'), privateKey)).toString('base64'),
      kid: id,
    }),
  };
}

const PUBLISHER = party('Example publisher', 'platform:example-publisher');
const OTHER = party('Another party');

/** A record PUBLISHER signed, carrying one withdrawal of it that `by` signed; `viewSigner` is the view's top-level copy. */
function bundle(by: Party, viewSigner: Party['signer'] | undefined, change: Record<string, unknown> = {}): string {
  const pkg: Record<string, unknown> = {
    type: 'content/analysis/v1',
    signer: PUBLISHER.signer,
    contentHash: {},
    output: 'A short note.',
    metadata: { createdAt: '2026-06-07T00:00:00.000Z', signingKeyId: PUBLISHER.signer.identifier },
  };
  const packageHash = recomputePackageHash(pkg);
  const node: Record<string, unknown> = {
    type: 'attestation/withdraws/v1',
    targetNodeId: packageHash,
    signer: by.signer,
    contentHash: {},
    metadata: { createdAt: '2026-06-08T00:00:00.000Z', signingKeyId: by.signer.identifier },
    effectiveAt: '2026-06-08T00:00:00.000Z',
    reason: 'a stated reason',
  };
  const nodeId = recomputePackageHash(node);
  return JSON.stringify({
    protocolVersion: '0.1.0',
    packageHash,
    package: pkg,
    signature: PUBLISHER.sign(packageHash),
    ...(viewSigner ? { signer: viewSigner } : {}),
    lifecycleAttestations: [{ node, nodeId, signature: by.sign(nodeId) }],
    ...change,
  });
}

async function lifecycleOf(text: string) {
  const { result } = await verifyResolved(await resolveInput('bundle', text));
  assert.equal(result.envelopeIntegrity.status, 'verified');
  assert.equal(result.signatureValid, true);
  assert.equal(result.lifecycle.source, 'attestation-chain');
  assert.equal(result.lifecycle.chain[0].signatureValid, true);
  return result.lifecycle.status;
}

const COPIES: Array<[string, Party['signer'] | undefined]> = [
  ['the package\'s signer', PUBLISHER.signer],
  ['no signer', undefined],
  ['another party', OTHER.signer],
];

test('a withdrawal by the signer the package names moves the status, whatever the view\'s copy says', async () => {
  for (const [copy, signer] of COPIES) assert.equal(await lifecycleOf(bundle(PUBLISHER, signer)), 'withdrawn', `the view names ${copy}`);
});

test('a withdrawal by another party does not move the status, whatever the view\'s copy says', async () => {
  for (const [copy, signer] of COPIES) assert.equal(await lifecycleOf(bundle(OTHER, signer)), 'active', `the view names ${copy}`);
});

/** The same record with its package not at hand. */
async function withoutPackage(by: Party, viewSigner: Party['signer'] | undefined, change: Record<string, unknown> = {}) {
  const { result } = await verifyResolved(await resolveInput('bundle', bundle(by, viewSigner, { package: undefined, ...change })));
  assert.equal(result.envelopeIntegrity.status, 'unavailable');
  assert.equal(result.lifecycle.source, 'attestation-chain');
  return { status: result.lifecycle.status, signatureValid: result.signatureValid };
}

test('with no package at hand, a withdrawal the record\'s own key signed moves the status, whatever the view\'s copy says', async () => {
  for (const [copy, signer] of COPIES) {
    assert.deepEqual(await withoutPackage(PUBLISHER, signer), { status: 'withdrawn', signatureValid: true }, `the view names ${copy}`);
  }
});

test('with no package at hand, a withdrawal another key signed does not move the status, whatever the view\'s copy says', async () => {
  for (const [copy, signer] of COPIES) {
    assert.deepEqual(await withoutPackage(OTHER, signer), { status: 'active', signatureValid: true }, `the view names ${copy}`);
  }
});

test('with no package at hand, no event counts for a record whose own signature does not verify', async () => {
  const { signature } = PUBLISHER.sign('e'.repeat(64));
  const { publicKey, kid, algorithm } = PUBLISHER.sign('');
  for (const [copy, signer] of COPIES) {
    assert.deepEqual(
      await withoutPackage(PUBLISHER, signer, { signature: { algorithm, publicKey, kid, signature } }),
      { status: 'active', signatureValid: false },
      `the view names ${copy}`,
    );
  }
});

test('a carried entry with no attestation in it is set aside, counted and shown, and the others are read', async () => {
  const [event] = (JSON.parse(bundle(PUBLISHER, undefined)) as { lifecycleAttestations: unknown[] }).lifecycleAttestations;
  for (const [carried, status, count] of [
    [[null], 'active', 1],
    [[null, event, { node: null }], 'withdrawn', 2],
  ] as Array<[unknown[], string, number]>) {
    const resolved = await resolveInput('bundle', bundle(PUBLISHER, undefined, { lifecycleAttestations: carried }));
    const { input, result } = await verifyResolved(resolved);
    assert.equal(result.lifecycle.status, status);
    assert.equal(result.lifecycle.entriesWithoutNode, count);
    const { rows, verdict } = presentVerification(resolved, input, result);
    const row = rows.find((r) => r.num === '10');
    assert.equal(row?.signal.label, 'Lifecycle entry carries no event');
    assert.equal(row?.signal.tier, 'attention');
    assert.deepEqual(row?.math.filter((l) => l.label === 'Carries no event'), [{ label: 'Carries no event', value: count === 1 ? '1 entry' : `${count} entries` }]);
    assert.notEqual(verdict.headline, 'Verification failed');
  }
  const { result } = await verifyResolved(await resolveInput('bundle', bundle(PUBLISHER, undefined)));
  assert.equal(result.lifecycle.entriesWithoutNode, undefined);
});
