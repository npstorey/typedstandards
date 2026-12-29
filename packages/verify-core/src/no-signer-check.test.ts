// Two readings of a record whose signer, or whose lifecycle, the package does not give:
//   - `checkAttestationNode` with a target whose signer is not known reads a
//     publisher-only attestation by the record's own key (specification §8.10.1);
//   - `verifyRecord` reads the view's `lifecycle` member when no carried `withdraws`,
//     `reinstates` or `supersedes` names the record (§8.10.4).
//
// No fixture: see no-signer-cases.test.ts.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  checkAttestationNode,
  computeEnvelopeHash,
  verifyLifecycleChain,
  verifyRecord,
  type AttestationCheckContext,
  type CarriedLifecycleNode,
  type FetchLike,
  type LifecycleResolution,
} from './index.ts';
import { NO_SIGNER_PACKAGE, OTHER_KEY, OTHER_KID, PACKAGE_HASH, RECORD_KEY, RECORD_KID, attest } from './no-signer-cases.test.ts';

const P = 'platform:example-publisher';

/** The context of a target record that names no signer. */
const withRecordKey = { target: { signerIdentifier: null, publicKey: RECORD_KEY.publicKey } } as unknown as AttestationCheckContext;

test('checkAttestationNode, no signer known: an attestation the record\'s key signed is authorized, whatever it names', () => {
  for (const named of [P, 'platform:any-name', RECORD_KEY.did]) {
    const check = checkAttestationNode(attest(RECORD_KEY, named, RECORD_KID), withRecordKey);
    assert.equal(check.status, 'authorized', named);
    assert.equal(check.keyBound, true, named);
  }
});

test('checkAttestationNode, no signer known: an attestation another key signed is another signer\'s', () => {
  assert.equal(checkAttestationNode(attest(OTHER_KEY, P, OTHER_KID), withRecordKey).status, 'other_signer');
  assert.equal(checkAttestationNode(attest(OTHER_KEY, OTHER_KEY.did, undefined), withRecordKey).status, 'other_signer');
});

test('checkAttestationNode, no signer known and no key to compare: not checked', () => {
  const noKey = { target: { signerIdentifier: null } } as unknown as AttestationCheckContext;
  assert.equal(checkAttestationNode(attest(RECORD_KEY, P, RECORD_KID), noKey).status, 'not_checked');
});

/** `carried` with `signer` as its node's signer, signed again by `key`. */
function signedAs(key: typeof RECORD_KEY, signer: unknown): CarriedLifecycleNode {
  const node: Record<string, unknown> = { ...attest(key, P, undefined).node, signer };
  if (signer === undefined) delete node['signer'];
  const nodeId = computeEnvelopeHash(node);
  return { node, nodeId, signature: key.sign(nodeId) };
}

test('no signer known: a node that names no signer reads as one that names any, by the key that signed it', () => {
  for (const signer of [{ identifier: null }, { identifier: '' }, {}, null, undefined, { identifier: P }]) {
    const named = JSON.stringify(signer);
    for (const [key, status, matched] of [[RECORD_KEY, 'authorized', true], [OTHER_KEY, 'other_signer', false]] as const) {
      const node = signedAs(key, signer);
      assert.equal(checkAttestationNode(node, withRecordKey).status, status, named);
      const [view] = verifyLifecycleChain([node], PACKAGE_HASH, null, { targetPublicKey: RECORD_KEY.publicKey }).chain;
      assert.equal(view.namesTarget, matched, named);
      assert.equal(view.signerMatchesTarget, matched, named);
    }
    // With no key of the record to compare, no node is the record's signer's.
    const [view] = verifyLifecycleChain([signedAs(RECORD_KEY, signer)], PACKAGE_HASH, null).chain;
    assert.equal(view.namesTarget, false, named);
  }
});

// --- The view's `lifecycle` member (§8.10.4) ------------------------------------

const noFetch: FetchLike = async (url) => {
  throw new Error(`no fetch expected, got ${url}`);
};
const OLD_FIELD = { status: 'withdrawn', withdrawnAt: '2026-09-03T00:00:00.000Z', withdrawnReason: 'an earlier reason' } as const;

/** Check #10 of the record, carrying `carried` and stating `lifecycle`. */
async function lifecycleOf(carried: CarriedLifecycleNode[] | undefined, lifecycle?: Record<string, unknown>) {
  const resolution = carried && verifyLifecycleChain(carried, PACKAGE_HASH, null, { targetPublicKey: RECORD_KEY.publicKey });
  const result = await verifyRecord(
    { package: NO_SIGNER_PACKAGE, packageHash: PACKAGE_HASH, signature: RECORD_KEY.sign(PACKAGE_HASH, RECORD_KID), ...(lifecycle ? { lifecycle: lifecycle as never } : {}) },
    { registry: undefined, fetch: noFetch, ...(resolution ? { lifecycleResolution: resolution } : {}) },
  );
  return { read: result.lifecycle, resolution };
}

const located = attest(RECORD_KEY, P, RECORD_KID, 'attestation/locatedAt/v1', { url: 'https://records.example.org/a' });
const revises = attest(RECORD_KEY, P, RECORD_KID, 'attestation/revises/v1', { successorNodeId: 'e'.repeat(64) });

test('the lifecycle member gives the status when no withdraws, reinstates or supersedes names the record', async () => {
  const { nodeId: _n, ...rest } = attest(RECORD_KEY, P, RECORD_KID);
  const elsewhere = { ...rest, node: { ...rest.node, targetNodeId: 'f'.repeat(64) }, nodeId: 'a'.repeat(64) };
  for (const [name, carried] of [['none', []], ['locatedAt', [located]], ['revises', [revises]], ['a withdrawal of another record', [elsewhere]]] as const) {
    const { read, resolution } = await lifecycleOf([...carried], OLD_FIELD);
    assert.equal(read.source, 'legacy-columns', name);
    assert.equal(read.status, 'withdrawn', name);
    assert.equal(read.withdrawnAt, OLD_FIELD.withdrawnAt, name);
    assert.equal(read.withdrawnReason, OLD_FIELD.withdrawnReason, name);
    // What the chain reported about the carried entries stays reported.
    assert.deepEqual(read.chain, resolution!.chain, name);
    assert.deepEqual(read.otherRecordAttestations, resolution!.otherRecordAttestations, name);
  }
});

test('the entries that fail or carry no node stay reported beside the lifecycle member', async () => {
  const failed = { ...located, signature: { ...located.signature, signature: revises.signature.signature } };
  const { read, resolution } = await lifecycleOf([failed, { node: null } as unknown as CarriedLifecycleNode], OLD_FIELD);
  assert.equal(read.source, 'legacy-columns');
  assert.equal(read.failedAttestations?.length, 1);
  assert.deepEqual(read.failedAttestations, resolution!.failedAttestations);
  assert.equal(read.entriesWithoutNode, 1);
});

test('the lifecycle member is not read beside a withdraws, reinstates or supersedes that names the record', async () => {
  const w = attest(RECORD_KEY, P, RECORD_KID);
  const cases: Record<string, CarriedLifecycleNode> = {
    'a counted withdraws': w,
    'another signer\'s withdraws': attest(OTHER_KEY, P, OTHER_KID),
    'a reinstates': attest(RECORD_KEY, P, RECORD_KID, 'attestation/reinstates/v1', { priorWithdrawalNodeId: 'b'.repeat(64) }),
    'a supersedes': attest(RECORD_KEY, P, RECORD_KID, 'attestation/supersedes/v1', { successorNodeId: 'e'.repeat(64) }),
    'a withdraws that does not verify': { ...w, signature: { ...w.signature, signature: revises.signature.signature } },
  };
  for (const [name, carried] of Object.entries(cases)) {
    const { read, resolution } = await lifecycleOf([carried], OLD_FIELD);
    assert.deepEqual(read, resolution, name);
    assert.equal(read.source, 'attestation-chain', name);
  }
});

test('a lifecycle member that states no withdrawal leaves the reading of the chain as it is', async () => {
  for (const lifecycle of [undefined, { status: 'active' }, { status: 'active', reinstatedAt: '2026-09-04T00:00:00.000Z' }]) {
    const { read, resolution } = await lifecycleOf([located], lifecycle);
    assert.deepEqual(read, resolution);
    assert.equal(read.source, 'attestation-chain');
    assert.equal((await lifecycleOf(undefined, lifecycle)).read.source, 'none');
  }
});

test('a lifecycle member that states a withdrawal and its reinstatement reads active, from that member', async () => {
  const { read } = await lifecycleOf([located], { ...OLD_FIELD, status: 'active', reinstatedAt: '2026-09-04T00:00:00.000Z' });
  assert.equal(read.source, 'legacy-columns');
  assert.equal(read.status, 'active');
  assert.equal(read.reinstatedAt, '2026-09-04T00:00:00.000Z');
});

test('a resolution that states a status or its time is returned as it is, whatever the lifecycle member states', async () => {
  const at = '2026-08-01T00:00:00.000Z';
  const stated: Record<string, LifecycleResolution> = {
    'withdrawn, then reinstated, from the member': { status: 'active', source: 'legacy-columns', chain: [], withdrawnAt: at, withdrawnReason: 'r', reinstatedAt: at },
    'superseded, with no chain entry': { status: 'superseded', source: 'attestation-chain', chain: [], supersededAt: at, successorNodeId: 'e'.repeat(64) },
    'withdrawn, with no chain entry': { status: 'withdrawn', source: 'attestation-chain', chain: [], withdrawnAt: at, withdrawnReason: 'r' },
    'withdrawn, with no time': { status: 'withdrawn', source: 'attestation-chain', chain: [] },
    'active, from the member': { status: 'active', source: 'legacy-columns', chain: [] },
    'active, with a withdrawal time': { status: 'active', source: 'attestation-chain', chain: [], withdrawnAt: at },
    'active, with a reinstatement time': { status: 'active', source: 'attestation-chain', chain: [], reinstatedAt: at },
    'active, with a supersession time': { status: 'active', source: 'attestation-chain', chain: [], supersededAt: at },
  };
  for (const [name, lifecycleResolution] of Object.entries(stated)) {
    for (const lifecycle of [OLD_FIELD, { ...OLD_FIELD, status: 'active', reinstatedAt: '2026-09-04T00:00:00.000Z' } as const]) {
      const { lifecycle: read } = await verifyRecord(
        { package: NO_SIGNER_PACKAGE, packageHash: PACKAGE_HASH, signature: RECORD_KEY.sign(PACKAGE_HASH, RECORD_KID), lifecycle },
        { registry: undefined, fetch: noFetch, lifecycleResolution },
      );
      assert.deepEqual(read, lifecycleResolution, name);
    }
  }
});
