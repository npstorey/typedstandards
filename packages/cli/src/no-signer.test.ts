// `verify` and `view` on a record whose package names no signer (specification
// §8.10.1), and `verify` on the view's `lifecycle` member (§8.10.4).
//
// The records are verify-core's shared cases (packages/verify-core/src/no-signer-cases.test.ts),
// loaded at run time by path; no fixture file. The commands run in this process over an
// in-memory `Io`.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import { lifecycleTargetOf, verifyLifecycleChain, verifyRecord, type VerifySignatureEnvelope } from '@typedstandards/verify-core';
import { EXIT } from './errors.ts';
import { run } from './run.ts';
import { memoryIo } from './harness.test.ts';
import { readingsOf, type CarriedNode } from './readings.ts';

type Json = Record<string, unknown>;
interface Case {
  id: string;
  what: string;
  record: { package: Json; packageHash: string; signature: VerifySignatureEnvelope };
  carried: CarriedNode;
  document: Json;
  status: string;
  reading: string;
}
interface Key {
  did: string;
}
interface Cases {
  NO_SIGNER_CASES: readonly Case[];
  RECORD_KEY: Key;
  OTHER_KEY: Key;
  RECORD_KID: string;
  OTHER_KID: string;
  attest(key: Key, identifier: string, kid: string | undefined, type?: string, payload?: Json): Json;
}
const CASES = fileURLToPath(new URL('../../verify-core/src/no-signer-cases.test.ts', import.meta.url));
const { NO_SIGNER_CASES, RECORD_KEY, OTHER_KEY, RECORD_KID, OTHER_KID, attest } = (await import(CASES)) as Cases;

const REGISTRY_URL = 'https://registry.example/.well-known/typed-publisher.json';
const FIRST = NO_SIGNER_CASES[0];
const P = 'platform:example-publisher';

const viewOf = (c: Case, change: Json = {}): Json => ({
  protocolVersion: '0.1.0',
  packageHash: c.record.packageHash,
  visibility: 'public',
  signature: c.record.signature,
  lifecycleAttestations: [c.carried],
  trustRegistryUrl: REGISTRY_URL,
  package: c.record.package,
  ...change,
});

interface Verified {
  code: number;
  out: string;
  err: string;
  lifecycle: { status: string; source: string; withdrawnAt?: string };
}

async function verify(view: Json): Promise<Verified> {
  const io = memoryIo({ 'view.json': JSON.stringify(view) });
  const code = await run(['verify', '--input', 'view.json', '--json'], io);
  const out = io.out.join('');
  return { code, out, err: io.err.join(''), lifecycle: out ? (JSON.parse(out) as Verified).lifecycle : { status: '', source: '' } };
}

const byId = (of: (c: Case) => string, cases = NO_SIGNER_CASES) => Object.fromEntries(cases.map((c) => [c.id, of(c)]));

test('verify, a package that names no signer: each case reads the status §8.10.1 gives with no key document', async () => {
  const read: Record<string, string> = {};
  for (const c of NO_SIGNER_CASES) read[c.id] = (await verify(viewOf(c))).lifecycle.status;
  assert.deepEqual(read, byId((c) => c.status));
});

test('verify, a document carried in the view gives no name: each case reads as with no document', async () => {
  const read: Record<string, string> = {};
  for (const c of NO_SIGNER_CASES) read[c.id] = (await verify(viewOf(c, { trustRegistry: c.document }))).lifecycle.status;
  assert.deepEqual(read, byId((c) => c.status));
});

// `verify` prints a signer reading only at attention or alarm, so the reading itself is
// read here, from the function and the target `verify` takes it from.
test('an attestation the status counts reads authorized, and one another key signed other_signer', async () => {
  const read: Record<string, string | undefined> = {};
  for (const c of NO_SIGNER_CASES) {
    const target = lifecycleTargetOf(c.record);
    const lifecycleResolution = verifyLifecycleChain([c.carried], c.record.packageHash, target.signerIdentifier, { targetPublicKey: target.publicKey });
    const result = await verifyRecord(c.record, { registry: undefined, lifecycleResolution });
    const readings = readingsOf(result, [c.carried], c.record.packageHash, target);
    read[c.id] = readings.find((r) => r.field === 'lifecycleAttestations[0].signer')?.status;
    assert.equal(read[c.id] === 'authorized', result.lifecycle.status === 'withdrawn', c.id);
  }
  assert.deepEqual(read, byId((c) => c.reading));
});

test('view, a package that names no signer: the lifecycle member states the status §8.10.1 gives', async () => {
  // Case 9's own signature does not verify, and `view` builds nothing for such a record.
  const cases = NO_SIGNER_CASES.filter((c) => c.id !== '9');
  assert.equal(cases.length, NO_SIGNER_CASES.length - 1);
  const read: Record<string, string> = {};
  for (const c of cases) {
    const { package: pkg, packageHash, signature } = c.record;
    const io = memoryIo({ 'signed.json': JSON.stringify({ package: pkg, envelopeHash: packageHash, signature }), 'node.json': JSON.stringify(c.carried) });
    const code = await run(['view', '--signed', 'signed.json', '--visibility', 'public', '--trust-registry-url', REGISTRY_URL, '--attestation', 'node.json'], io);
    assert.equal(code, EXIT.ok, `${c.id}: ${io.err.join('')}`);
    const view = JSON.parse(io.out.join('')) as { lifecycle: { status: string } };
    read[c.id] = view.lifecycle.status;
    // And `verify` reads the view `view` printed the same way.
    assert.equal((await verify(view as unknown as Json)).lifecycle.status, view.lifecycle.status, c.id);
  }
  assert.deepEqual(read, byId((c) => c.status, cases));
});

// --- The view's `lifecycle` member ------------------------------------------------

const OLD_FIELD = { status: 'withdrawn', withdrawnAt: '2026-09-03T00:00:00.000Z', withdrawnReason: 'an earlier reason' };
const NOT_SIGNED = /typedstandards verify: [^\n]*lifecycle[^\n]*no signature covers/;

test('verify reads the lifecycle member when nothing carried withdraws, reinstates or supersedes, and says no signature covers it', async () => {
  const located = attest(RECORD_KEY, P, RECORD_KID, 'attestation/locatedAt/v1', { url: 'https://records.example.org/a' });
  for (const lifecycleAttestations of [undefined, [], [located]]) {
    const without = await verify(viewOf(FIRST, { lifecycleAttestations }));
    const r = await verify(viewOf(FIRST, { lifecycleAttestations, lifecycle: OLD_FIELD }));
    assert.equal(r.lifecycle.status, 'withdrawn');
    assert.equal(r.lifecycle.source, 'legacy-columns');
    assert.equal(r.lifecycle.withdrawnAt, OLD_FIELD.withdrawnAt);
    assert.match(r.err, NOT_SIGNED);
    assert.equal(r.err.match(/no signature covers/g)?.length, 1);
    assert.equal(r.code, without.code, 'the exit code is unchanged');
    assert.doesNotMatch(without.err, NOT_SIGNED);
  }
});

test('verify does not read the lifecycle member beside an entry that withdraws, reinstates or supersedes the record', async () => {
  const other = attest(OTHER_KEY, P, OTHER_KID);
  const r = await verify(viewOf(FIRST, { lifecycleAttestations: [other], lifecycle: OLD_FIELD }));
  assert.equal(r.lifecycle.status, 'active');
  assert.equal(r.lifecycle.source, 'attestation-chain');
  assert.doesNotMatch(r.err, NOT_SIGNED);
});

test('verify, a lifecycle member that states no withdrawal changes nothing', async () => {
  const located = attest(RECORD_KEY, P, RECORD_KID, 'attestation/locatedAt/v1', { url: 'https://records.example.org/a' });
  for (const lifecycleAttestations of [undefined, [located]]) {
    const without = await verify(viewOf(FIRST, { lifecycleAttestations }));
    for (const lifecycle of [null, {}, { status: 'active' }]) {
      const r = await verify(viewOf(FIRST, { lifecycleAttestations, lifecycle }));
      assert.deepEqual([r.code, r.out, r.err], [without.code, without.out, without.err]);
    }
  }
});

test('verify refuses a lifecycle member of the wrong shape, as it does the view\'s other members', async () => {
  for (const [lifecycle, says] of [
    ['withdrawn', /--input: lifecycle must be an object/],
    [[OLD_FIELD], /--input: lifecycle must be an object/],
    [{ withdrawnAt: 1 }, /--input: lifecycle\.withdrawnAt must be a string/],
    [{ ...OLD_FIELD, reinstatedAt: {} }, /--input: lifecycle\.reinstatedAt must be a string/],
  ] as const) {
    const r = await verify(viewOf(FIRST, { lifecycle }));
    assert.equal(r.code, EXIT.usage);
    assert.match(r.err, says);
  }
});
