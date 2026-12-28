// What a verifier reads as a record's JSON text (specification §8.2): one byte order
// mark at the start is skipped and changes no hash; a noncharacter is hashed as it
// stands; a surrogate code point without its pair, in a string or a member name of the
// package, is refused, because such a string has no UTF-8 form.
//
// Fixtures: packages built here, on both hash chains, and signed at run time under a
// fixed throwaway seed.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { ed25519, ed25519ph } from '@noble/curves/ed25519.js';
import * as core from './index.ts';

const { ED25519_SPKI_PREFIX, computeEnvelopeHash, jcs, parseStrictJson, sha256Hex, verifyRecord } = core;

const SEED = new Uint8Array(32).fill(7);
const b64 = (bytes: Uint8Array) => Buffer.from(bytes).toString('base64');
const PUBLIC_KEY = b64(Uint8Array.from([...ED25519_SPKI_PREFIX, ...ed25519.getPublicKey(SEED)]));
const failFetch = (() => {
  throw new Error('no network');
}) as unknown as core.FetchLike;

type Json = Record<string, unknown>;

const v01 = (extra: Json): Json => ({ contentHash: { sha256: 'a'.repeat(64) }, metadata: { signingKeyId: 'k' }, ...extra });
const legacy = (extra: Json): Json => ({ metadata: { signingKeyId: 'k' }, ...extra });

const signed = (packageHash: string) => ({
  signature: b64(ed25519ph.sign(new TextEncoder().encode(packageHash), SEED)),
  publicKey: PUBLIC_KEY,
  algorithm: 'Ed25519ph',
  kid: 'k',
});

const verify = (pkg: Json, packageHash: string) =>
  verifyRecord({ package: pkg, packageHash, signature: signed(packageHash) }, { registry: undefined, fetch: failFetch });

test('a byte order mark at the start of the file is skipped and changes no hash', () => {
  const text = JSON.stringify(v01({ output: 'x' }));
  const bytes = new TextEncoder().encode(text);
  const marked = Uint8Array.from([0xef, 0xbb, 0xbf, ...bytes]);
  assert.equal(computeEnvelopeHash(parseStrictJson(marked) as Json), computeEnvelopeHash(parseStrictJson(bytes) as Json));
  // One mark only, and only at the start.
  assert.throws(() => parseStrictJson(Uint8Array.from([0xef, 0xbb, 0xbf, ...marked])));
});

test('bytes that are not UTF-8, and text after the top-level value, are refused; white space after it is not', () => {
  const bytes = new TextEncoder().encode('{"a":1}');
  assert.deepEqual(parseStrictJson(Uint8Array.from([...bytes, 0x0a, 0x20])), { a: 1 });
  assert.throws(() => parseStrictJson(Uint8Array.from([...bytes.subarray(0, 2), 0xff, ...bytes.subarray(2)])));
  assert.throws(() => parseStrictJson(Uint8Array.from([...bytes, 0x7d])));
});

test('a noncharacter in a string or a member name is hashed as it stands, and verifies', async () => {
  for (const text of ['\ufdd0', '\uffff', '\u{1ffff}']) {
    for (const make of [v01, legacy]) {
      for (const pkg of [make({ output: `a${text}b` }), make({ [`a${text}b`]: 1 })]) {
        const expected = sha256Hex(make === v01 ? jcs(pkg) : JSON.stringify(pkg));
        assert.equal(computeEnvelopeHash(pkg), expected);
        const r = await verify(pkg, expected);
        assert.equal(r.hashMatch, true);
        assert.equal(r.signatureValid, true);
      }
    }
  }
});

test('a paired surrogate verifies on both chains; one without its pair is refused by name, with where it is', async () => {
  const UnpairedSurrogateError = (core as unknown as Record<string, new () => Error>)['UnpairedSurrogateError'];
  assert.equal(typeof UnpairedSurrogateError, 'function', 'the refusal has its own error class');
  for (const make of [v01, legacy]) {
    const paired = make({ extensions: { 'a/b': ['\ud83d\ude00'] } });
    assert.equal((await verify(paired, computeEnvelopeHash(paired))).hashMatch, true);

    for (const [text, what] of [['\ud800', 'high alone'], ['\udc00', 'low alone'], ['\udc00\ud800', 'reversed'], ['x\ud800x', 'inside text']] as const) {
      for (const [pkg, pointer] of [
        [make({ extensions: { 'a/b': ['ok', text] } }), '/extensions/a~1b/1'],
        [make({ extensions: { [text]: 1 } }), '/extensions'],
      ] as const) {
        const named = (err: unknown) => err instanceof UnpairedSurrogateError && (err as unknown as { pointer: string }).pointer === pointer;
        // The hash JSON.stringify's escape would give, which is not a hash of the package.
        await assert.rejects(verify(pkg, sha256Hex(JSON.stringify(pkg))), named, `${what} at ${pointer}`);
        assert.throws(() => computeEnvelopeHash(pkg), named, `${what} at ${pointer}`);
      }
    }
  }
});

test('the search for an unpaired surrogate reads a deeply nested package without recursion', () => {
  let deep: unknown = 'end';
  for (let i = 0; i < 50_000; i++) deep = [deep];
  const find = (core as unknown as Record<string, (v: unknown) => string | undefined>)['findUnpairedSurrogate'];
  assert.equal(find({ deep }), undefined);
});
