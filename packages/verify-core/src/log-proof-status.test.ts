// Check 8's status (spec §9.2 check #8): `absent`, `included`, `matched`, `failed`
// or `unconfirmed`, with the reason for the last two.
//
// The rule: a log proof supplied in full that does not hold for this record is
// `failed`; a proof with a missing or empty field or member, a checkpoint with no
// signature line of a pinned key, and a log that could not be read are
// `unconfirmed`. Each failing input below is one change to a captured proof that
// reads `included` unchanged.
//
// The captures are the commitment bundles `q15-255b8e.json` and `q15-d67b8e.json`
// in `apps/web/src/lib/__fixtures__/` (their README gives the capture).

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  verifyRecord,
  verifyRekorEntry,
  type FetchLike,
  type RekorInclusionProof,
  type VerifyInput,
} from './index.ts';

interface CarriedView {
  packageHash: string;
  rekorEntryId: string;
  rekorEntryBody: string;
  rekorInclusionProof: string;
}

const view = (name: string): CarriedView =>
  JSON.parse(readFileSync(new URL(`../../../apps/web/src/lib/__fixtures__/${name}`, import.meta.url), 'utf8')) as CarriedView;

const A = view('q15-255b8e.json');
const B = view('q15-d67b8e.json');
const proofA = JSON.parse(A.rekorInclusionProof) as RekorInclusionProof;

const noFetch = (() => {
  throw new Error('no request is expected');
}) as unknown as FetchLike;

type Log = Pick<VerifyInput, 'rekorEntryId' | 'rekorInclusionProof' | 'rekorEntryBody'>;

/** The status and reason of check 8 for record A with these log fields. */
async function check(log: Log, fetch: FetchLike = noFetch) {
  const r = await verifyRecord({ package: null, packageHash: A.packageHash, lifecycle: null, ...log }, { registry: undefined, fetch });
  return r.rekorCheck;
}

const otherHexDigit = (hex: string) => hex.slice(0, -1) + (hex.endsWith('0') ? '1' : '0');
const entryWith = (change: (entry: { kind: string; apiVersion: string; spec: { data: { hash: { algorithm: string; value: string } } } }) => void): string => {
  const entry = JSON.parse(Buffer.from(A.rekorEntryBody, 'base64').toString('utf8'));
  change(entry);
  return Buffer.from(JSON.stringify(entry)).toString('base64');
};

/** The checkpoint's text before its signature lines, and those lines. */
const [note, signatures] = (() => {
  const at = proofA.checkpoint.indexOf('\n\n');
  return [proofA.checkpoint.slice(0, at), proofA.checkpoint.slice(at + 2)];
})();

function response(json: unknown, ok = true): FetchLike {
  return async () => ({
    ok,
    status: ok ? 200 : 503,
    headers: new Headers(),
    arrayBuffer: async () => new TextEncoder().encode(JSON.stringify(json)).buffer as ArrayBuffer,
    text: async () => JSON.stringify(json),
    json: async () => json,
  });
}

test('check 8: the captured proof reads included, as JSON text and as a JSON object', async () => {
  for (const rekorInclusionProof of [A.rekorInclusionProof, proofA]) {
    assert.deepEqual(await check({ rekorEntryBody: A.rekorEntryBody, rekorInclusionProof }), { status: 'included' });
  }
});

test('check 8: a complete proof that does not hold for this record reads failed, with its reason', async () => {
  const cases: Array<[string, Partial<RekorInclusionProof> | string, string, string]> = [
    ['another record\'s entry and proof', B.rekorInclusionProof, B.rekorEntryBody, 'entry_not_this_record'],
    ['an entry of another kind', {}, entryWith((e) => { e.kind = 'rekord'; }), 'entry_not_this_record'],
    ['an entry of another version', {}, entryWith((e) => { e.apiVersion = '0.0.2'; }), 'entry_not_this_record'],
    ['an entry that names another algorithm', {}, entryWith((e) => { e.spec.data.hash.algorithm = 'sha256'; }), 'entry_not_this_record'],
    ['an entry that records another hash', {}, entryWith((e) => { e.spec.data.hash.value = otherHexDigit(e.spec.data.hash.value); }), 'entry_not_this_record'],
    ['an entry body that is not base64 of JSON', {}, Buffer.from(A.rekorEntryBody, 'base64').toString('hex'), 'entry_not_this_record'],
    ['the entry with other bytes around the same values', {}, entryWith((e) => { Object.assign(e, { note: 'x' }); }), 'root_mismatch'],
    ['a changed path hash', { hashes: [otherHexDigit(proofA.hashes[0]), ...proofA.hashes.slice(1)] }, A.rekorEntryBody, 'root_mismatch'],
    ['a path one hash short', { hashes: proofA.hashes.slice(0, -1) }, A.rekorEntryBody, 'proof_wrong_length'],
    ['another leaf index', { logIndex: proofA.logIndex + 1 }, A.rekorEntryBody, 'proof_wrong_length'],
    ['a leaf index outside the tree', { logIndex: proofA.treeSize }, A.rekorEntryBody, 'leaf_index_out_of_range'],
    ['another root hash', { rootHash: otherHexDigit(proofA.rootHash) }, A.rekorEntryBody, 'root_mismatch'],
    ['a checkpoint that states another size', { checkpoint: proofA.checkpoint.replace(String(proofA.treeSize), String(proofA.treeSize + 1)) }, A.rekorEntryBody, 'checkpoint_root_mismatch'],
    ['a signature line of the pinned key over another text', { checkpoint: `${note}\nx\n\n${signatures}` }, A.rekorEntryBody, 'checkpoint_signature_invalid'],
    ['a checkpoint that is not a signed note', { checkpoint: 'x' }, A.rekorEntryBody, 'checkpoint_unparseable'],
    ['a member of another type', { logIndex: String(proofA.logIndex) as unknown as number }, A.rekorEntryBody, 'proof_malformed'],
    ['a proof that is not JSON', 'x', A.rekorEntryBody, 'proof_malformed'],
    ['a proof that is a JSON array', '[1]', A.rekorEntryBody, 'proof_malformed'],
  ];
  for (const [label, change, rekorEntryBody, reason] of cases) {
    const rekorInclusionProof = typeof change === 'string' ? change : JSON.stringify({ ...proofA, ...change });
    assert.deepEqual(await check({ rekorEntryBody, rekorInclusionProof }), { status: 'failed', reason }, label);
  }
});

test('check 8: an incomplete proof reads unconfirmed', async () => {
  const without = (member: keyof RekorInclusionProof) => {
    const { [member]: _, ...rest } = proofA;
    return JSON.stringify(rest);
  };
  const members = ['logIndex', 'treeSize', 'rootHash', 'hashes', 'checkpoint'] as const;
  const cases: Array<[string, Log]> = [
    ['no entry body', { rekorInclusionProof: A.rekorInclusionProof }],
    ['an empty entry body', { rekorInclusionProof: A.rekorInclusionProof, rekorEntryBody: '' }],
    ['no inclusion proof', { rekorEntryBody: A.rekorEntryBody }],
    ['{} as the inclusion proof', { rekorEntryBody: A.rekorEntryBody, rekorInclusionProof: '{}' }],
    ['{} alone', { rekorInclusionProof: '{}' }],
    ['null as the inclusion proof\'s JSON', { rekorEntryBody: A.rekorEntryBody, rekorInclusionProof: 'null' }],
    ...members.map((m): [string, Log] => [`no ${m}`, { rekorEntryBody: A.rekorEntryBody, rekorInclusionProof: without(m) }]),
    ...members.map((m): [string, Log] => [`${m} null`, { rekorEntryBody: A.rekorEntryBody, rekorInclusionProof: JSON.stringify({ ...proofA, [m]: null }) }]),
    ['an empty path in a tree of more than one leaf', { rekorEntryBody: A.rekorEntryBody, rekorInclusionProof: JSON.stringify({ ...proofA, hashes: [] }) }],
    ['an empty checkpoint', { rekorEntryBody: A.rekorEntryBody, rekorInclusionProof: JSON.stringify({ ...proofA, checkpoint: '' }) }],
  ];
  for (const [label, log] of cases) assert.deepEqual(await check(log), { status: 'unconfirmed', reason: 'proof_incomplete' }, label);
});

test('check 8: a checkpoint with no signature line of a pinned key reads unconfirmed', async () => {
  const cases: Array<[string, string]> = [
    ['a signature line of another name', `${note}\n\n${signatures.replace('rekor.sigstore.dev', 'log.example.org')}`],
    ['no signature line', `${note}\n\n`],
    ['no signature line and no blank line', `${note}\n`],
  ];
  for (const [label, checkpoint] of cases) {
    assert.deepEqual(
      await check({ rekorEntryBody: A.rekorEntryBody, rekorInclusionProof: JSON.stringify({ ...proofA, checkpoint }) }),
      { status: 'unconfirmed', reason: 'checkpoint_unknown_anchor' },
      label,
    );
  }
});

test('check 8: no log field, or each null or empty, reads absent', async () => {
  for (const log of [
    {},
    { rekorEntryId: null, rekorInclusionProof: null, rekorEntryBody: null },
    { rekorEntryId: '', rekorInclusionProof: '', rekorEntryBody: '' },
  ]) {
    assert.deepEqual(await check(log), { status: 'absent' });
  }
});

test('check 8, fetched: this record\'s entry reads included with its proof and matched without one', async () => {
  const entry = { body: A.rekorEntryBody, logIndex: 7, integratedTime: 1700000000 };
  const withProof = response({ [A.rekorEntryId]: { ...entry, verification: { inclusionProof: proofA } } });
  assert.deepEqual(await check({ rekorEntryId: A.rekorEntryId }, withProof), { status: 'included' });
  assert.deepEqual(await check({ rekorEntryId: A.rekorEntryId }, response({ [A.rekorEntryId]: entry })), { status: 'matched' });
  // An empty carried proof adds nothing, so the fetched entry decides.
  assert.deepEqual(
    await check({ rekorEntryId: A.rekorEntryId, rekorInclusionProof: '{}' }, response({ [A.rekorEntryId]: entry })),
    { status: 'matched' },
  );
});

test('check 8, fetched: another record\'s entry reads failed, and a log that cannot be read unconfirmed', async () => {
  const other = response({ [A.rekorEntryId]: { body: B.rekorEntryBody, logIndex: 7, integratedTime: 1700000000 } });
  const cases: Array<[string, FetchLike, string, string]> = [
    ['another record\'s entry', other, 'failed', 'entry_not_this_record'],
    ['an error answer', response({}, false), 'unconfirmed', 'log_unavailable'],
    ['no entry in the answer', response({}), 'unconfirmed', 'log_unavailable'],
    ['an entry with no body', response({ [A.rekorEntryId]: { logIndex: 7 } }), 'unconfirmed', 'log_unavailable'],
    ['no connection', noFetch, 'unconfirmed', 'log_unavailable'],
  ];
  for (const [label, fetch, status, reason] of cases) {
    const entry = await verifyRekorEntry(A.rekorEntryId, A.packageHash, { fetch });
    assert.equal(entry.verified, false, label);
    assert.equal(entry.reason, reason, label);
    assert.deepEqual(await check({ rekorEntryId: A.rekorEntryId }, fetch), { status, reason }, label);
  }
});

test('check 8: a carried proof that holds reads included when the log cannot be read, and failed when the log\'s entry is another record\'s', async () => {
  const log = { rekorEntryId: A.rekorEntryId, rekorEntryBody: A.rekorEntryBody, rekorInclusionProof: A.rekorInclusionProof };
  assert.deepEqual(await check(log), { status: 'included' });
  const other = response({ [A.rekorEntryId]: { body: B.rekorEntryBody } });
  assert.deepEqual(await check(log, other), { status: 'failed', reason: 'entry_not_this_record' });
});
