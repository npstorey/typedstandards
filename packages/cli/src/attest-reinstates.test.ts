// `attest` signs an attestation/reinstates/v1 (typedstandards#120; spec §8.10.1,
// §8.12.1): `priorWithdrawalNodeId` is required, 64 lowercase hex, and `reason` is
// optional. The whole path is run: sign, withdraw, attest, view with both, verify.
//
// The last tests hold what `verify` does with a carried entry: a reinstatement lifts only
// the withdrawal it names (§8.10.1), and an entry that names the record and does not hold
// fails it (§8.8.1).
// It reads the status from the latest lifecycle node by the record's signer, and
// requires the field to be present; README.md says so.
//
// Fixture provenance: no fixture file. Every record and node is signed in the test
// with a fresh random seed.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { deriveKeyDerivedIdentifierFromKey } from '@typedstandards/produce-core';
import { EXIT } from './errors.ts';
import { run } from './run.ts';
import { SEED_VARIABLE, cli, fileInput, memoryIo, newSeed, scratch } from './harness.test.ts';

const REINSTATES = 'attestation/reinstates/v1';
const SIGNER = { bindingTier: 'pseudonymous', displayName: 'Example signer' };
const PLATFORM_SIGNER = { bindingTier: 'platform', displayName: 'Example platform', identifier: 'platform:example-publisher' };
const TARGET = 'a'.repeat(64);
const PRIOR = 'b'.repeat(64);
const T1 = '2026-09-27T00:00:00.000Z';
const T2 = '2026-09-28T00:00:00.000Z';

interface Printed {
  node: Record<string, unknown>;
  nodeId: string;
  signature: { signature: string; publicKey: string; kid?: string };
}
interface Verified {
  ok: boolean;
  lifecycle: { status: string; reinstatedAt?: string; reinstatedReason?: string; chain: Array<{ nodeId: string }> };
}

/** Run one command in process over JSON files, with the seed given, or none for null. */
async function runWith(args: string[], files: Record<string, unknown>, seedB64: string | null) {
  const io = memoryIo(
    Object.fromEntries(Object.entries(files).map(([name, v]) => [name, typeof v === 'string' ? v : JSON.stringify(v)])),
    seedB64 === null ? {} : { [SEED_VARIABLE]: seedB64 },
  );
  const code = await run(args, io);
  return { code, out: io.out.join(''), err: io.err.join('') };
}

const attest = (input: unknown, seedB64: string | null = newSeed().b64) => runWith(['attest', '--input', 'a.json'], { 'a.json': input }, seedB64);

/** A signed record, and a withdrawal of it, both by one fresh seed. */
async function withdrawnRecord() {
  const seed = newSeed();
  const s = await runWith(['sign', '--input', 'in.json', '--output-file', 'f.txt'], { 'in.json': fileInput(), 'f.txt': 'A signed file.\n' }, seed.b64);
  assert.equal(s.code, EXIT.ok, s.err);
  const target = (JSON.parse(s.out) as { envelopeHash: string }).envelopeHash;
  const w = await runWith(['withdraw', '--input', 'w.json'], { 'w.json': { targetNodeId: target, reason: 'a stated reason', signer: SIGNER, createdAt: T1 } }, seed.b64);
  assert.equal(w.code, EXIT.ok, w.err);
  return { seed, signed: s.out, target, withdrawal: w.out, withdrawalId: (JSON.parse(w.out) as Printed).nodeId };
}

/** `view` of a record carrying the nodes given, in order. */
function viewOf(signed: string, nodes: string[]) {
  const files = Object.fromEntries(nodes.map((n, i) => [`n${i}.json`, n]));
  return runWith(['view', '--signed', 's.json', '--visibility', 'public', ...nodes.flatMap((_, i) => ['--attestation', `n${i}.json`])], { 's.json': signed, ...files }, null);
}

async function verifyJson(view: unknown) {
  const r = await runWith(['verify', '--input', 'v.json', '--json'], { 'v.json': view }, null);
  return { ...r, json: JSON.parse(r.out) as Verified };
}

test('sign, withdraw, attest a reinstates naming the withdrawal: the view carrying both reads active, in either order', async () => {
  const r = await withdrawnRecord();
  const before = await viewOf(r.signed, [r.withdrawal]);
  assert.equal((await verifyJson(before.out)).json.lifecycle.status, 'withdrawn', 'PREMISE: the withdrawal alone reads withdrawn');

  const re = await attest({ type: REINSTATES, targetNodeId: r.target, priorWithdrawalNodeId: r.withdrawalId, reason: 'the finding stands', signer: SIGNER, createdAt: T2 }, r.seed.b64);
  assert.equal(re.code, EXIT.ok, re.err);
  assert.equal(re.err, '');

  for (const nodes of [[r.withdrawal, re.out], [re.out, r.withdrawal]]) {
    const view = await viewOf(r.signed, nodes);
    assert.equal(view.code, EXIT.ok, view.err);
    assert.equal((JSON.parse(view.out) as { lifecycle: { status: string } }).lifecycle.status, 'active');
    const v = await verifyJson(view.out);
    assert.equal(v.code, EXIT.ok, v.err);
    assert.equal(v.json.ok, true);
    assert.equal(v.json.lifecycle.status, 'active');
    assert.equal(v.json.lifecycle.reinstatedAt, T2);
    assert.equal(v.json.lifecycle.reinstatedReason, 'the finding stands');
    assert.equal(v.json.lifecycle.chain.length, 2);
  }
});

test('a reinstates with a different targetNodeId changes no status: view refuses it, and a view that carries it still reads withdrawn', async () => {
  const r = await withdrawnRecord();
  const re = await attest({ type: REINSTATES, targetNodeId: TARGET, priorWithdrawalNodeId: r.withdrawalId, signer: SIGNER, createdAt: T2 }, r.seed.b64);
  assert.equal(re.code, EXIT.ok, re.err);

  const refused = await viewOf(r.signed, [r.withdrawal, re.out]);
  assert.equal(refused.code, EXIT.usage);
  assert.equal(refused.out, '');
  assert.match(refused.err, new RegExp(`targets ${TARGET}, not this record`));

  const view = JSON.parse((await viewOf(r.signed, [r.withdrawal])).out) as { lifecycleAttestations: unknown[] };
  view.lifecycleAttestations.push(JSON.parse(re.out));
  const v = await verifyJson(view);
  assert.equal(v.json.lifecycle.status, 'withdrawn');
  assert.deepEqual(v.json.lifecycle.chain.map((n) => n.nodeId), [r.withdrawalId]);
  assert.match(v.err, /#10 lifecycleAttestations\[1\]\.targetNodeId: other_record \(attention\)/);
});

test('attest reinstates prints exactly its §8.12.1 fields, with and without the optional reason', async () => {
  const structural = ['contentCanonicalization', 'contentHash', 'metadata', 'signer', 'targetNodeId', 'type'];
  for (const extra of [{}, { reason: 'the finding stands' }]) {
    const seed = newSeed();
    const r = await attest({ type: REINSTATES, targetNodeId: TARGET, priorWithdrawalNodeId: PRIOR, signer: SIGNER, ...extra }, seed.b64);
    assert.equal(r.code, EXIT.ok, r.err);
    const { node } = JSON.parse(r.out) as Printed;
    assert.deepEqual(Object.keys(node).sort(), [...structural, 'priorWithdrawalNodeId', ...Object.keys(extra)].sort());
    assert.equal(node['priorWithdrawalNodeId'], PRIOR);
    assert.equal(node['reason'], (extra as { reason?: string }).reason);
    assert.deepEqual(node['signer'], { ...SIGNER, identifier: deriveKeyDerivedIdentifierFromKey(seed.bytes) });
  }
});

test('attest refuses a reinstates input, exit 2 with a plain message and nothing on stdout, before the seed is read', async () => {
  const input = { type: REINSTATES, targetNodeId: TARGET, priorWithdrawalNodeId: PRIOR, signer: SIGNER };
  const { priorWithdrawalNodeId: _p, ...without } = input;
  const malformed = /^typedstandards attest: priorWithdrawalNodeId must be the withdrawal's nodeId: 64 lowercase hex characters\n$/;
  const cases: Array<[unknown, RegExp]> = [
    [without, /^typedstandards attest: priorWithdrawalNodeId is required\n$/],
    [{ ...input, priorWithdrawalNodeId: null }, /priorWithdrawalNodeId must be a string/],
    [{ ...input, priorWithdrawalNodeId: '' }, malformed],
    [{ ...input, priorWithdrawalNodeId: 'B'.repeat(64) }, malformed],
    [{ ...input, priorWithdrawalNodeId: 'b'.repeat(63) }, malformed],
    [{ ...input, priorWithdrawalNodeId: `${PRIOR}\n` }, malformed],
    [{ ...input, reason: ' ' }, /reason must not be empty/],
    [{ ...input, successorNodeId: PRIOR }, /successorNodeId is not a field of attestation\/reinstates\/v1/],
    [{ ...input, effectiveAt: T1 }, /effectiveAt is not a field of attestation\/reinstates\/v1/],
    [{ ...input, type: 'attestation/supersedes/v1' }, /priorWithdrawalNodeId is not a field of attestation\/supersedes\/v1/],
  ];
  for (const [bad, message] of cases) {
    const r = await attest(bad, null);
    assert.equal(r.code, EXIT.usage, `${String(message)}: ${r.err}`);
    assert.equal(r.out, '');
    assert.match(r.err, message);
  }
});

test('attest reinstates: a did:key the seed does not derive exits 1 with nothing on stdout; any other identifier prints', async () => {
  const input = { type: REINSTATES, targetNodeId: TARGET, priorWithdrawalNodeId: PRIOR };
  const other = await attest({ ...input, signer: { ...SIGNER, identifier: deriveKeyDerivedIdentifierFromKey(newSeed().bytes) } });
  assert.equal(other.code, EXIT.verificationFailed, other.err);
  assert.equal(other.out, '');
  assert.match(other.err, /did not verify offline, so nothing was printed/);
  const platform = await attest({ ...input, signer: PLATFORM_SIGNER });
  assert.equal(platform.code, EXIT.ok, platform.err);
  assert.equal(platform.err, '');
  assert.deepEqual((JSON.parse(platform.out) as Printed).node['signer'], PLATFORM_SIGNER);
});

test('the built bin: sign, withdraw, attest, view, verify, each with the times it fills', () => {
  const dir = scratch();
  try {
    const env = { [SEED_VARIABLE]: newSeed().b64 };
    const s = cli(['sign', '--input', dir.write('in.json', JSON.stringify(fileInput())), '--output-file', dir.write('f.txt', 'A signed file.\n')], { env });
    assert.equal(s.code, 0, s.err);
    const targetNodeId = s.json()['envelopeHash'];
    const w = cli(['withdraw', '--input', '-'], { env, stdin: JSON.stringify({ targetNodeId, reason: 'a stated reason', signer: SIGNER }) });
    assert.equal(w.code, 0, w.err);
    const re = cli(['attest', '--input', '-'], { env, stdin: JSON.stringify({ type: REINSTATES, targetNodeId, priorWithdrawalNodeId: w.json()['nodeId'], signer: SIGNER }) });
    assert.equal(re.code, 0, re.err);
    const view = cli(['view', '--signed', dir.write('s.json', s.out), '--visibility', 'public', '--withdrawal', dir.write('w.json', w.out), '--attestation', dir.write('r.json', re.out)]);
    assert.equal(view.code, 0, view.err);
    const v = cli(['verify', '--input', '-', '--json'], { stdin: view.out });
    assert.equal(v.code, 0, v.err);
    assert.equal((v.json() as unknown as Verified).lifecycle.status, 'active');
  } finally {
    dir.cleanup();
  }
});

test('a reinstates that names another withdrawal leaves the record withdrawn: attention, exit 0', async () => {
  const r = await withdrawnRecord();
  const re = await attest({ type: REINSTATES, targetNodeId: r.target, priorWithdrawalNodeId: PRIOR, signer: SIGNER, createdAt: T2 }, r.seed.b64);
  const view = await viewOf(r.signed, [r.withdrawal, re.out]);
  assert.equal(view.code, EXIT.ok, view.err);
  assert.equal((JSON.parse(view.out) as { lifecycle: { status: string } }).lifecycle.status, 'withdrawn');
  for (const { err } of [view, await verifyJson(view.out)]) {
    assert.match(err, /#10 lifecycleAttestations\[1\]\.priorWithdrawalNodeId: reinstatement_unmatched \(attention\)/);
  }
  const v = await verifyJson(view.out);
  assert.equal(v.code, EXIT.ok, v.err);
  assert.equal(v.json.lifecycle.status, 'withdrawn');
});

test('a carried entry that names the record and does not hold fails it, exit 1; one that holds, or names another record, does not', async () => {
  const r = await withdrawnRecord();
  const view = JSON.parse((await viewOf(r.signed, [r.withdrawal])).out) as { lifecycleAttestations: Array<{ node: object; nodeId: string; signature: object }> };
  const entry = view.lifecycleAttestations[0]!;
  const carrying = (change: object) => verifyJson({ ...view, lifecycleAttestations: [{ ...entry, ...change }] });
  assert.equal((await carrying({})).code, EXIT.ok, 'as it was signed');
  const failing: Array<[string, object, RegExp]> = [
    ['another nodeId', { nodeId: PRIOR }, /lifecycleAttestations\[0\]\.nodeId: false \(alarm\)/],
    ['another reason', { node: { ...entry.node, reason: 'another' } }, /lifecycleAttestations\[0\]\.signature: signature_mismatch \(alarm\)/],
    ['an empty signature', { signature: { ...entry.signature, signature: '' } }, /lifecycleAttestations\[0\]\.signature: signature_malformed \(alarm\)/],
  ];
  for (const [what, change, message] of failing) {
    const v = await carrying(change);
    assert.equal(v.code, EXIT.verificationFailed, `${what}: ${v.err}`);
    assert.match(v.err, message, what);
  }
  const other = await carrying({ node: { ...entry.node, targetNodeId: TARGET } });
  assert.equal(other.code, EXIT.ok, 'an entry about another record is set aside');
});
