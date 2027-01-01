// The words of the #10 row for a status read from the view's `lifecycle` member. That
// member is the host's own statement, which no signature covers, and a verifier says so
// (specification §8.10.4).
//
// Exercised through `resolveInput`, `verifyResolved` and `presentVerification`, the code
// the /verify page runs, in Node, on a self-contained bundle signed here with a
// throwaway key.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { recomputePackageHash } from '@typedstandards/verify-core';
import { LIFECYCLE_SOURCE_SIGNALS } from './trust-signal.ts';
import { presentVerification, resolveInput, verifyResolved } from './verify-flow.ts';

const LABEL = 'The host\'s earlier-format record, which no signature covers';
const DETAIL = 'Status comes from the host\'s earlier-format record of a withdrawal or reinstatement. No signature covers it.';

const { publicKey, privateKey } = generateKeyPairSync('ed25519');
const PKG = { type: 'content/analysis/v1', metadata: { createdAt: '2026-09-01T00:00:00.000Z' }, output: 'A note.' };
const PACKAGE_HASH = recomputePackageHash(PKG);
const BUNDLE = {
  protocolVersion: '0.1.0',
  packageHash: PACKAGE_HASH,
  visibility: 'public',
  signature: {
    algorithm: 'Ed25519',
    publicKey: publicKey.export({ type: 'spki', format: 'der' }).toString('base64'),
    signature: sign(null, Buffer.from(PACKAGE_HASH, 'utf8'), privateKey).toString('base64'),
  },
  package: PKG,
};

/** The #10 row the page renders for the bundle with `more` added to it. */
async function rowFor(more: Record<string, unknown>) {
  const resolved = await resolveInput('bundle', JSON.stringify({ ...BUNDLE, ...more }));
  const { input, result } = await verifyResolved(resolved);
  const { rows, verdict } = presentVerification(resolved, input, result);
  const row = rows.find((r) => r.num === '10');
  assert.ok(row, 'row #10 is rendered');
  return { row, verdict };
}

/** The #10 row's lines, by label, for the bundle with `lifecycle` as its member. */
async function rowTen(lifecycle: Record<string, string> | undefined): Promise<Record<string, unknown>> {
  const { row } = await rowFor(lifecycle ? { lifecycle } : {});
  return Object.fromEntries((row.math ?? []).map((line) => [line.label, line.value]));
}

/** What the row states: its tier and its words. */
const wordsOf = ({ tier, label, detail }: { tier: string; label: string; detail?: string }) => ({ tier, label, detail });

/** A lifecycle event on the record, made on a day of September 2026 and signed by the record's own key. */
function signedEvent(type: string, day: string, payload: Record<string, unknown>) {
  const node = {
    type: `attestation/${type}/v1`,
    targetNodeId: PACKAGE_HASH,
    signer: { bindingTier: 'platform', identifier: 'platform:example-publisher', displayName: 'Example' },
    metadata: { createdAt: `2026-09-${day}T00:00:00.000Z` },
    ...payload,
  };
  const nodeId = recomputePackageHash(node);
  const signature = sign(null, Buffer.from(nodeId, 'utf8'), privateKey).toString('base64');
  return { node, nodeId, signature: { ...BUNDLE.signature, signature } };
}
const signedWithdrawal = (reason: unknown = 'a stated reason', day = '02') => signedEvent('withdraws', day, { reason });
const signedReinstatement = (priorWithdrawalNodeId: string, day = '03') =>
  signedEvent('reinstates', day, { priorWithdrawalNodeId, reason: 'a reason to reinstate' });

const SIGNED_WITHDRAWAL_WORDS = {
  tier: 'normal',
  label: 'Withdrawn by the publisher',
  detail: 'The publisher has withdrawn this package — a legitimate signed action.',
};
const NEVER_WITHDRAWN_WORDS = { tier: 'normal', label: 'Active', detail: 'This package has not been withdrawn.' };
const reasonOf = (row: { math: readonly { label: string; value: string }[] }) => row.math.find((line) => line.label === 'Reason')?.value;

test('the #10 row says that no signature covers a status read from the lifecycle member', async () => {
  const withdrawn = { status: 'withdrawn', withdrawnAt: '2026-09-03T00:00:00.000Z', withdrawnReason: 'a stated reason' };
  assert.deepEqual(await rowTen(withdrawn), { State: 'withdrawn', 'Derived from': LABEL });
  const reinstated = { ...withdrawn, status: 'active', reinstatedAt: '2026-09-04T00:00:00.000Z' };
  assert.deepEqual(await rowTen(reinstated), { State: 'active', 'Derived from': LABEL });
});

test('the #10 row does not say it when the member states no withdrawal', async () => {
  for (const lifecycle of [undefined, { status: 'active' }]) {
    assert.deepEqual(await rowTen(lifecycle), { State: 'active', 'Derived from': LIFECYCLE_SOURCE_SIGNALS.none.label });
  }
});

test('the source\'s detail says it too', () => {
  assert.equal(LIFECYCLE_SOURCE_SIGNALS['legacy-columns'].detail, DETAIL);
});

test('a withdrawal read from the lifecycle member: the row says it is withdrawn and that no signature covers it', async () => {
  const lifecycle = { status: 'withdrawn', withdrawnAt: '2026-09-03T00:00:00.000Z', withdrawnReason: 'a stated reason' };
  const { row, verdict } = await rowFor({ lifecycle });
  assert.deepEqual(wordsOf(row.signal), {
    tier: 'normal',
    label: 'Withdrawn',
    detail: 'This package is withdrawn. No signature covers this status.',
  });
  // The state is no caveat, from either source: the headline is that of a signed one.
  const signed = await rowFor({ lifecycleAttestations: [signedWithdrawal()] });
  assert.deepEqual(verdict, signed.verdict);
});

test('a signed withdrawal: the row\'s words are the publisher\'s, beside a lifecycle member or without one', async () => {
  const lifecycle = { status: 'withdrawn', withdrawnAt: '2026-09-03T00:00:00.000Z', withdrawnReason: 'a stated reason' };
  for (const more of [{}, { lifecycle }]) {
    const { row } = await rowFor({ lifecycleAttestations: [signedWithdrawal()], ...more });
    assert.deepEqual(wordsOf(row.signal), SIGNED_WITHDRAWAL_WORDS);
    assert.equal(row.math.find((line) => line.label === 'Derived from')?.value, LIFECYCLE_SOURCE_SIGNALS['attestation-chain'].label);
  }
});

test('a signed withdrawal: the row shows the reason in the signed withdrawal, not the lifecycle member\'s', async () => {
  const lifecycle = { status: 'withdrawn', withdrawnAt: '2026-09-03T00:00:00.000Z', withdrawnReason: 'the host\'s words' };
  for (const more of [{}, { lifecycle }]) {
    const { row } = await rowFor({ lifecycleAttestations: [signedWithdrawal('the signed words')], ...more });
    assert.equal(reasonOf(row), 'the signed words');
  }
});

test('a signed withdrawal whose reason is not text: the same words, and no Reason line', async () => {
  const { row } = await rowFor({ lifecycleAttestations: [signedWithdrawal(5)] });
  assert.deepEqual(wordsOf(row.signal), SIGNED_WITHDRAWAL_WORDS);
  assert.equal(reasonOf(row), undefined);
});

test('a record withdrawn and reinstated by signed events: the row says both, and shows no Reason line', async () => {
  const withdrawal = signedWithdrawal();
  const { row } = await rowFor({ lifecycleAttestations: [withdrawal, signedReinstatement(withdrawal.nodeId)] });
  assert.deepEqual(wordsOf(row.signal), {
    tier: 'normal',
    label: 'Active',
    detail: 'The publisher withdrew this package and later reinstated it.',
  });
  assert.equal(reasonOf(row), undefined);
});

test('a record reinstated and withdrawn again: the row reads withdrawn, with the latest reason', async () => {
  const first = signedWithdrawal('the first reason');
  const again = signedWithdrawal('the second reason', '04');
  const { row } = await rowFor({ lifecycleAttestations: [first, signedReinstatement(first.nodeId), again] });
  assert.deepEqual(wordsOf(row.signal), SIGNED_WITHDRAWAL_WORDS);
  assert.equal(reasonOf(row), 'the second reason');
});

test('a withdrawal and its reinstatement read from the lifecycle member: the row says both, and that no signature covers them', async () => {
  const lifecycle = { status: 'active', withdrawnAt: '2026-09-03T00:00:00.000Z', reinstatedAt: '2026-09-04T00:00:00.000Z' };
  const { row } = await rowFor({ lifecycle });
  assert.deepEqual(wordsOf(row.signal), {
    tier: 'normal',
    label: 'Active',
    detail: 'This package was withdrawn and later reinstated. No signature covers this status.',
  });
});

test('a record never withdrawn: the row says so, with no Reason line', async () => {
  for (const more of [{}, { lifecycle: { status: 'active' } }, { lifecycleAttestations: [signedEvent('revises', '02', { successorNodeId: 'a'.repeat(64) })] }]) {
    const { row } = await rowFor(more);
    assert.deepEqual(wordsOf(row.signal), NEVER_WITHDRAWN_WORDS);
    assert.equal(reasonOf(row), undefined);
  }
});
