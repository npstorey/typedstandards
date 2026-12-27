// Check #2: the form of `signature` and `publicKey`, and the two algorithm labels
// (specification §8.3.1). `signature` is the RFC 4648 §4 base64 of 64 bytes, and
// `publicKey` that of the 44-byte DER SubjectPublicKeyInfo: the standard alphabet,
// `=` padding, no white space. `algorithm` is `Ed25519ph` or `Ed25519`, spelled so;
// an absent label is read as `Ed25519ph`; any other value is `unsupported_algorithm`.
//
// Fixtures: a package built here and signed at run time under a fixed throwaway seed
// (32 bytes of 7). Every refused spelling stands beside the one that passes.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { ed25519, ed25519ph } from '@noble/curves/ed25519.js';
import * as core from './index.ts';

const { ED25519_SPKI_PREFIX, computeEnvelopeHash, extractRawPublicKey, verifyAttestationNode, verifyRecord, verifySignature } = core;

const SEED = new Uint8Array(32).fill(7);
const b64 = (bytes: Uint8Array) => Buffer.from(bytes).toString('base64');
const PUBLIC_KEY = b64(Uint8Array.from([...ED25519_SPKI_PREFIX, ...ed25519.getPublicKey(SEED)]));
const PKG = { metadata: { signingKeyId: 'test:form' }, output: 'The answer is 42.' };
const HASH = computeEnvelopeHash(PKG);
const MESSAGE = new TextEncoder().encode(HASH);
const SIGNATURE = b64(ed25519ph.sign(MESSAGE, SEED));
const PLAIN = b64(ed25519.sign(MESSAGE, SEED));

const failFetch = (() => {
  throw new Error('no network');
}) as unknown as core.FetchLike;

/** Check #2 of a record signed as given: the verdict, and the reason when it fails. */
async function check2(signature: unknown, publicKey: unknown, label: { algorithm?: unknown } = { algorithm: 'Ed25519ph' }) {
  const envelope = { signature, publicKey, kid: 'test:form', ...label } as core.VerifySignatureEnvelope;
  const r = await verifyRecord({ package: PKG, packageHash: HASH, signature: envelope }, { registry: undefined, fetch: failFetch });
  const node = verifyAttestationNode(PKG, HASH, envelope);
  // An attestation whose `signature` is empty reads as unsigned, so only a value is compared.
  if (signature !== '') {
    assert.equal(node.signatureValid, r.signatureValid, 'an attestation node is read by the same rule');
    assert.equal((node as { signatureFailReason?: string }).signatureFailReason, (r as { signatureFailReason?: string }).signatureFailReason);
  }
  return { valid: r.signatureValid, reason: (r as { signatureFailReason?: string }).signatureFailReason };
}

/** Two spellings only a forgiving decoder reads: no padding, and a line feed inside. */
const spellings = (value: string): Array<[string, string]> => [
  ['no padding', value.replace(/=+$/, '')],
  ['a line feed', `${value.slice(0, 20)}\n${value.slice(20)}`],
  ['a space before', ` ${value}`],
  ['a space after', `${value} `],
  ['a tab inside', `${value.slice(0, 8)}\t${value.slice(8)}`],
  ['one padding character too many', `${value}=`],
];

test('PREMISE: the platform decoder reads the unpadded and the spaced spellings', () => {
  for (const [what, spelling] of spellings(SIGNATURE).slice(0, 5)) {
    assert.equal(atob(spelling), atob(SIGNATURE), what);
  }
});

test('check #2: signature in the RFC 4648 §4 form passes; the same bytes in another spelling fail', async () => {
  assert.deepEqual(await check2(SIGNATURE, PUBLIC_KEY), { valid: true, reason: undefined });
  for (const [what, spelling] of spellings(SIGNATURE)) {
    assert.deepEqual(await check2(spelling, PUBLIC_KEY), { valid: false, reason: 'signature_malformed' }, what);
  }
});

test('check #2: publicKey in the RFC 4648 §4 form passes; the same bytes in another spelling fail', async () => {
  assert.deepEqual(await check2(SIGNATURE, PUBLIC_KEY), { valid: true, reason: undefined });
  for (const [what, spelling] of spellings(PUBLIC_KEY)) {
    assert.deepEqual(await check2(SIGNATURE, spelling), { valid: false, reason: 'public_key_malformed' }, what);
    assert.throws(() => extractRawPublicKey(spelling), Error, what);
  }
});

test('check #2: a value that decodes to another length fails', async () => {
  const signature = Buffer.from(SIGNATURE, 'base64');
  const key = Buffer.from(PUBLIC_KEY, 'base64');
  for (const bytes of [signature.subarray(0, 63), Buffer.concat([signature, Buffer.from([0])]), Buffer.alloc(0)]) {
    assert.deepEqual(await check2(b64(bytes), PUBLIC_KEY), { valid: false, reason: 'signature_malformed' }, `${bytes.length} bytes`);
  }
  for (const bytes of [key.subarray(12), key.subarray(0, 43), Buffer.concat([key, Buffer.from([0])])]) {
    assert.deepEqual(await check2(SIGNATURE, b64(bytes)), { valid: false, reason: 'public_key_malformed' }, `${bytes.length} bytes`);
  }
});

test('check #2: a value that is not a string fails, and does not throw', async () => {
  for (const value of [7, true, {}, ['AA==']]) {
    assert.deepEqual(await check2(value, PUBLIC_KEY), { valid: false, reason: 'signature_malformed' }, JSON.stringify(value));
    assert.deepEqual(await check2(SIGNATURE, value), { valid: false, reason: 'public_key_malformed' }, JSON.stringify(value));
  }
});

test('check #2: spare bits in the last character do not change the decoded bytes, and pass', async () => {
  // RFC 4648 §3.5 leaves these to the decoder. 64 bytes leave four spare bits, 44 leave two.
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  const withSpareBit = (value: string) => {
    const at = value.indexOf('=') - 1;
    return value.slice(0, at) + alphabet[alphabet.indexOf(value[at]) | 1] + value.slice(at + 1);
  };
  assert.notEqual(withSpareBit(SIGNATURE), SIGNATURE);
  assert.equal((await check2(withSpareBit(SIGNATURE), PUBLIC_KEY)).valid, true);
  assert.notEqual(withSpareBit(PUBLIC_KEY), PUBLIC_KEY);
  assert.equal((await check2(SIGNATURE, withSpareBit(PUBLIC_KEY))).valid, true);
});

test('check #2: the two labels select their algorithm, and an absent label is Ed25519ph', async () => {
  assert.equal((await check2(SIGNATURE, PUBLIC_KEY, { algorithm: 'Ed25519ph' })).valid, true);
  assert.equal((await check2(PLAIN, PUBLIC_KEY, { algorithm: 'Ed25519' })).valid, true);
  assert.equal((await check2(SIGNATURE, PUBLIC_KEY, {})).valid, true);
  assert.deepEqual(await check2(PLAIN, PUBLIC_KEY, {}), { valid: false, reason: 'signature_mismatch' });
  assert.deepEqual(await check2(SIGNATURE, PUBLIC_KEY, { algorithm: 'Ed25519' }), { valid: false, reason: 'signature_mismatch' });
});

test('check #2: any other label is unsupported_algorithm, whichever algorithm made the signature', async () => {
  for (const algorithm of ['RS256', 'ed25519ph', 'ED25519PH', 'ed25519', 'EdDSA', '', ' Ed25519ph', null, 7, {}, ['Ed25519ph']]) {
    for (const signature of [SIGNATURE, PLAIN]) {
      assert.deepEqual(
        await check2(signature, PUBLIC_KEY, { algorithm }),
        { valid: false, reason: 'unsupported_algorithm' },
        JSON.stringify(algorithm),
      );
    }
    assert.equal(verifySignature(HASH, SIGNATURE, PUBLIC_KEY, algorithm as string), false, JSON.stringify(algorithm));
  }
});

test('check #2: a signature by another key is signature_mismatch, and an absent one gives no verdict and no reason', async () => {
  const other = b64(ed25519ph.sign(MESSAGE, new Uint8Array(32).fill(8)));
  assert.deepEqual(await check2(other, PUBLIC_KEY), { valid: false, reason: 'signature_mismatch' });
  const unsigned = await verifyRecord({ package: PKG, packageHash: HASH }, { registry: undefined, fetch: failFetch });
  assert.equal(unsigned.signatureValid, null);
  assert.ok(!('signatureFailReason' in unsigned));
});
