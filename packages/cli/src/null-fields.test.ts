// What `verify` reads in a member that is null: a signature envelope's `kid` (spec
// §8.3.1), and a view's proofs and log entry id (§8.8.1, §9.2 checks #7 and #8). Null
// says the file carries none, as a missing member does. Every record is signed here.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { EXIT } from './errors.ts';
import { run } from './run.ts';
import { SEED_VARIABLE, fileInput, memoryIo, newSeed } from './harness.test.ts';

type Json = Record<string, unknown>;

async function signedAndView(): Promise<{ signed: Json; view: Json }> {
  const env = { [SEED_VARIABLE]: newSeed().b64 };
  const signing = memoryIo({ 'i.json': JSON.stringify(fileInput({ output: 'An answer.' })) }, env);
  assert.equal(await run(['sign', '--input', 'i.json'], signing), EXIT.ok, signing.err.join(''));
  const signed = signing.out.join('');
  const viewing = memoryIo({ 's.json': signed });
  assert.equal(await run(['view', '--signed', 's.json', '--visibility', 'public'], viewing), EXIT.ok, viewing.err.join(''));
  return { signed: JSON.parse(signed) as Json, view: JSON.parse(viewing.out.join('')) as Json };
}

async function verify(file: Json): Promise<{ code: number; out: string; err: string }> {
  const io = memoryIo({ 'r.json': JSON.stringify(file) });
  const code = await run(['verify', '--input', 'r.json', '--json'], io);
  return { code, out: io.out.join(''), err: io.err.join('') };
}

const without = (o: Json, key: string): Json => Object.fromEntries(Object.entries(o).filter(([k]) => k !== key));

test('verify: a null kid reads as no kid, in what sign prints and in a view', async () => {
  const { signed, view } = await signedAndView();
  for (const file of [signed, view]) {
    const signature = file['signature'] as Json;
    const missing = await verify({ ...file, signature: without(signature, 'kid') });
    const carriesNull = await verify({ ...file, signature: { ...signature, kid: null } });
    assert.equal(missing.code, EXIT.ok, missing.err);
    assert.equal(carriesNull.code, EXIT.ok, carriesNull.err);
    assert.equal(carriesNull.out, missing.out);
    assert.equal(carriesNull.err, missing.err);
  }
});

test('verify: a kid that is neither null nor a string, and a null algorithm, exit 2', async () => {
  const { signed } = await signedAndView();
  const signature = signed['signature'] as Json;
  for (const kid of [0, 5, false, {}, []]) {
    const r = await verify({ ...signed, signature: { ...signature, kid } });
    assert.equal(r.code, EXIT.usage, JSON.stringify(kid));
    assert.match(r.err, /kid must be a string/);
  }
  assert.equal((await verify({ ...signed, signature: { ...signature, algorithm: null } })).code, EXIT.usage);
});

test('verify: a view\'s proof or log entry id that is null reads as absent', async () => {
  const { view } = await signedAndView();
  const plain = await verify(view);
  assert.equal(plain.code, EXIT.ok, plain.err);
  const fields = ['rfc3161Timestamp', 'rekorEntryId', 'rekorInclusionProof', 'rekorEntryBody'];
  for (const change of [...fields.map((f) => ({ [f]: null })), Object.fromEntries(fields.map((f) => [f, null]))]) {
    assert.deepEqual(await verify({ ...view, ...change }), plain, JSON.stringify(change));
  }
  for (const field of fields) {
    const r = await verify({ ...view, [field]: 5 });
    assert.equal(r.code, EXIT.usage, field);
    assert.match(r.err, new RegExp(`${field} must be a string`));
  }
});
