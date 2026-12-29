// `lifecycleTargetOf`: the signer a record's lifecycle attestations are matched against
// (specification §8.10.1), and the status it gives through `verifyLifecycleChain`.
//
// No fixture: see no-signer-cases.test.ts.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  MalformedRegistryError,
  lifecycleTargetOf,
  verifyLifecycleChain,
  type LifecycleKeyBinding,
  type TrustRegistry,
  type TrustRegistryProvenance,
} from './index.ts';
import { NO_SIGNER_CASES, NO_SIGNER_PACKAGE, OTHER_KEY, PACKAGE_HASH, RECORD_KEY, RECORD_KID, type NoSignerCase } from './no-signer-cases.test.ts';

const P = 'platform:example-publisher';
const { publicKey } = RECORD_KEY;
const SIGNATURE = RECORD_KEY.sign(PACKAGE_HASH, RECORD_KID);
const RECORD = { package: NO_SIGNER_PACKAGE, packageHash: PACKAGE_HASH, signature: SIGNATURE };
const FIRST = NO_SIGNER_CASES[0];

const held = (document: unknown, registryProvenance?: TrustRegistryProvenance): LifecycleKeyBinding => ({
  registry: document as TrustRegistry,
  ...(registryProvenance ? { registryProvenance } : {}),
});
/** The first case's document, with its one entry changed. */
const documentWith = (change: Record<string, unknown>) => ({ keys: [{ ...FIRST.document.keys[0], ...change }] });

function statusOf(c: NoSignerCase, binding: LifecycleKeyBinding): string {
  const target = lifecycleTargetOf(c.record, binding);
  return verifyLifecycleChain([c.carried], c.record.packageHash, target.signerIdentifier, { ...binding, targetPublicKey: target.publicKey }).status;
}
const byId = (of: (c: NoSignerCase) => string) => Object.fromEntries(NO_SIGNER_CASES.map((c) => [c.id, of(c)]));

test('each case reads the status §8.10.1 gives: no document, a carried one, and one of no stated provenance', () => {
  assert.deepEqual(byId((c) => statusOf(c, {})), byId((c) => c.status));
  assert.deepEqual(byId((c) => statusOf(c, held(c.document, 'bundle'))), byId((c) => c.status));
  assert.deepEqual(byId((c) => statusOf(c, held(c.document))), byId((c) => c.status));
});

test('each case reads the status §8.10.1 gives with the document fetched from its declared URL', () => {
  assert.deepEqual(byId((c) => statusOf(c, held(c.document, 'declared-url'))), byId((c) => c.declaredStatus));
});

test('a package that names a signer gives that name and the envelope\'s key, whatever the document says', () => {
  const pkg = { ...NO_SIGNER_PACKAGE, signer: { bindingTier: 'platform', identifier: 'platform:named', displayName: 'Named' } };
  for (const signature of [SIGNATURE, RECORD_KEY.sign('0'.repeat(64), RECORD_KID)]) {
    assert.deepEqual(lifecycleTargetOf({ ...RECORD, package: pkg, signature }, held(FIRST.document, 'declared-url')), { signerIdentifier: 'platform:named', publicKey });
  }
  // It reads no document, so one that cannot be read does not matter.
  assert.equal(lifecycleTargetOf({ ...RECORD, package: pkg }, held({}, 'declared-url')).signerIdentifier, 'platform:named');
});

test('a package names no signer when signer is absent or no object, or identifier is absent, no string or empty', () => {
  for (const signer of [undefined, null, 'platform:text', 7, [], {}, { identifier: null }, { identifier: 7 }, { identifier: '' }]) {
    const record = { ...RECORD, package: { ...NO_SIGNER_PACKAGE, signer } };
    assert.deepEqual(lifecycleTargetOf(record), { signerIdentifier: null, publicKey }, JSON.stringify(signer));
    assert.deepEqual(lifecycleTargetOf(record, held(FIRST.document, 'declared-url')), { signerIdentifier: P, publicKey }, JSON.stringify(signer));
  }
});

test('an identity the document does not record as text that is not empty gives no name', () => {
  for (const signerIdentity of [undefined, null, 'platform:text', {}, { identifier: '' }, { identifier: 7 }]) {
    assert.deepEqual(lifecycleTargetOf(RECORD, held(documentWith({ signerIdentity }), 'declared-url')), { signerIdentifier: null, publicKey });
  }
});

test('the entry is found by kid and key, and by the key alone when the envelope has no kid', () => {
  const underAnotherKid = held(documentWith({ kid: 'example:another-kid' }), 'declared-url');
  assert.equal(lifecycleTargetOf(RECORD, underAnotherKid).signerIdentifier, null);
  for (const kid of [undefined, null, '']) {
    assert.equal(lifecycleTargetOf({ ...RECORD, signature: { ...SIGNATURE, kid } }, underAnotherKid).signerIdentifier, P);
  }
});

test('the entries that decide the key give the name: a more restrictive one stands alone', () => {
  const [entry] = FIRST.document.keys;
  const other = { bindingTier: 'platform', identifier: 'platform:another-publisher', displayName: 'Another' };
  const document = { keys: [entry, { ...entry, status: 'revoked', signerIdentity: other }] };
  assert.equal(lifecycleTargetOf(RECORD, held(document, 'declared-url')).signerIdentifier, 'platform:another-publisher');
});

test('a key-derived identity is used only when the record\'s own key gives it', () => {
  const identity = (identifier: string) => held(documentWith({ signerIdentity: { bindingTier: 'pseudonymous', identifier } }), 'declared-url');
  assert.equal(lifecycleTargetOf(RECORD, identity(RECORD_KEY.did)).signerIdentifier, RECORD_KEY.did);
  for (const did of [OTHER_KEY.did, 'did:key:', 'did:key:zNotAKey']) assert.equal(lifecycleTargetOf(RECORD, identity(did)).signerIdentifier, null, did);
});

test('with no signer known, the key is given only when the record\'s signature verifies under it', () => {
  const none = { signerIdentifier: null };
  assert.deepEqual(lifecycleTargetOf({ ...RECORD, signature: RECORD_KEY.sign('0'.repeat(64), RECORD_KID) }), none);
  for (const signature of [undefined, null, {}, { publicKey }]) assert.deepEqual(lifecycleTargetOf({ ...RECORD, signature }), none);
  assert.deepEqual(lifecycleTargetOf(RECORD), { signerIdentifier: null, publicKey });
});

test('a package that is not at hand gives no name, whatever the document says', () => {
  assert.deepEqual(lifecycleTargetOf({ ...RECORD, package: null }, held(FIRST.document, 'declared-url')), { signerIdentifier: null, publicKey });
});

test('a document fetched from its declared URL that has no list of keys throws', () => {
  assert.throws(() => lifecycleTargetOf(RECORD, held({}, 'declared-url')), MalformedRegistryError);
  assert.equal(lifecycleTargetOf(RECORD, held({}, 'bundle')).signerIdentifier, null);
});
