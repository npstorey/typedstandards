// `verify` reads check #2 by specification §8.3.1's form and labels, and names why it
// failed; and it states the refusal of a package that holds a surrogate code point
// without its pair (§8.2), as it does for a repeated member name.
//
// Fixture: a record the command signs here, under the public RFC 8032 test seed. Each
// refused file differs from it in one place.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { EXIT } from './errors.ts';
import { run } from './run.ts';
import { RFC8032_TEST_1_B64, SEED_VARIABLE, fileInput, memoryIo } from './harness.test.ts';

type Json = Record<string, unknown>;

/** A record signed here by the command itself, under the public RFC 8032 test seed. */
async function signedRecord(): Promise<Json & { signature: Json; package: Json }> {
  const io = memoryIo({ 'in.json': JSON.stringify(fileInput({ output: 'one line' })) }, { [SEED_VARIABLE]: RFC8032_TEST_1_B64 });
  assert.equal(await run(['sign', '--input', 'in.json'], io), EXIT.ok, io.err.join(''));
  return JSON.parse(io.out.join('')) as Json & { signature: Json; package: Json };
}

async function verify(text: string | Uint8Array) {
  const io = memoryIo({ 'r.json': text });
  const code = await run(['verify', '--input', 'r.json'], io);
  const out = io.out.join('');
  return { code, failures: out ? (JSON.parse(out) as { failures: Json[] }).failures : null, err: io.err.join('') };
}

test('verify: the record as signed passes, and a label or a spelling outside §8.3.1 fails check #2 by name', async () => {
  const record = await signedRecord();
  assert.equal((await verify(JSON.stringify(record))).code, EXIT.ok);
  const signature = record.signature['signature'] as string;
  const publicKey = record.signature['publicKey'] as string;
  for (const [change, status] of [
    [{ algorithm: 'RS256' }, 'unsupported_algorithm'],
    [{ algorithm: '' }, 'unsupported_algorithm'],
    [{ signature: signature.replace(/=+$/, '') }, 'signature_malformed'],
    [{ publicKey: `${publicKey.slice(0, 20)}\n${publicKey.slice(20)}` }, 'public_key_malformed'],
    [{ algorithm: 'Ed25519' }, 'signature_mismatch'],
  ] as const) {
    const r = await verify(JSON.stringify({ ...record, signature: { ...record.signature, ...change } }));
    assert.equal(r.code, EXIT.verificationFailed, r.err);
    assert.deepEqual(r.failures?.filter((f) => f['check'] === '#2'), [{ check: '#2', field: 'signatureValid', status }], JSON.stringify(change));
  }
});

test('verify: a byte order mark before the record is skipped', async () => {
  const text = JSON.stringify(await signedRecord());
  assert.equal((await verify(Uint8Array.from([0xef, 0xbb, 0xbf, ...new TextEncoder().encode(text)]))).code, EXIT.ok);
});

test('verify: an unpaired surrogate in the package is a stated refusal, not an internal error', async () => {
  const text = JSON.stringify(await signedRecord());
  const changed = text.replace('"one line"', '"one \\ud800 line"');
  assert.notEqual(changed, text);
  const r = await verify(changed);
  assert.equal(r.code, EXIT.usage, r.err);
  assert.equal(r.failures, null, 'no verdict is printed');
  assert.match(r.err, /surrogate code point without its pair/);
  assert.match(r.err, /"\/output"/);
  assert.doesNotMatch(r.err, /internal error/);
});

test('sign: an input that holds an unpaired surrogate is refused, and nothing is signed', async () => {
  const io = memoryIo(
    { 'in.json': JSON.stringify(fileInput({ output: 'one line' })).replace('one line', 'one \\ud800 line') },
    { [SEED_VARIABLE]: RFC8032_TEST_1_B64 },
  );
  assert.equal(await run(['sign', '--input', 'in.json'], io), EXIT.usage, io.err.join(''));
  assert.equal(io.out.join(''), '');
  assert.match(io.err.join(''), /surrogate code point without its pair/);
});
