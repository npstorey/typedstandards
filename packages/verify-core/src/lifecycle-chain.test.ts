// Independent lifecycle-chain verification tests (civic-ai-tools-website#119 P3).
//
// `verifyLifecycleChain` is the browser/offline path that resolves #10 from carried
// signed attestation nodes with no reference-implementation dependency. Because it
// must NOT trust the carrier, each node is gated on reachability + integrity +
// signature before it can move the publisher's status. These build synthetic signed
// nodes (Ed25519ph) and prove: a valid chain resolves the state; a forged signature,
// a hash≠nodeId, and an attestation targeting a different node are all EXCLUDED; the
// §8.10.3 retention asymmetry holds; and withdrawn→reinstated resolves correctly.
// The last tests hold §8.10.1's order and its rule that a reinstatement lifts only the
// withdrawal it names, and §8.8.1's rule for an entry that names the record and fails.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { ed25519, ed25519ph } from '@noble/curves/ed25519.js';
import {
  MalformedAttestationError,
  checkAttestationNode,
  verifyLifecycleChain,
  computeEnvelopeHash,
  computeContentHashSha256,
  LEGACY_JSON_CANONICALIZATION,
  ATTESTATION_WITHDRAWS,
  ATTESTATION_REINSTATES,
  ATTESTATION_SUPERSEDES,
  type CarriedLifecycleNode,
} from './index.ts';

const ED25519_SPKI_PREFIX = Uint8Array.from([
  0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
]);
const b64 = (b: Uint8Array) => Buffer.from(b).toString('base64');
function rawToSpkiB64(rawPub: Uint8Array): string {
  const der = new Uint8Array(ED25519_SPKI_PREFIX.length + rawPub.length);
  der.set(ED25519_SPKI_PREFIX, 0);
  der.set(rawPub, ED25519_SPKI_PREFIX.length);
  return b64(der);
}

const CONTENT_NODE_ID = 'a'.repeat(64);
const PUBLISHER = { bindingTier: 'platform', identifier: 'platform:civic-ai-tools', displayName: 'Platform' };
const OUTSIDER = { bindingTier: 'platform', identifier: 'someone:else', displayName: 'Outsider' };
const SEED = Uint8Array.from(Array.from({ length: 32 }, (_u, i) => (i * 11 + 5) & 0xff));

/** Build a signed attestation node (mirrors the server's buildAttestationNode shape). */
function buildAttestation(opts: {
  type: string;
  targetNodeId?: string;
  /** Null for a node whose metadata has no `createdAt`. */
  createdAt: string | null;
  signer?: typeof PUBLISHER;
  seed?: Uint8Array;
  reason?: string;
  effectiveAt?: string;
  priorWithdrawalNodeId?: string;
  successorNodeId?: string;
}): CarriedLifecycleNode {
  const seed = opts.seed ?? SEED;
  const base: Record<string, unknown> = {
    metadata: { schemaVersion: '0.1.0', packageId: '00000000-0000-4000-8000-000000000001', ...(opts.createdAt !== null ? { createdAt: opts.createdAt } : {}) },
    type: opts.type,
    signer: opts.signer ?? PUBLISHER,
    targetNodeId: opts.targetNodeId ?? CONTENT_NODE_ID,
    contentCanonicalization: LEGACY_JSON_CANONICALIZATION,
    ...(opts.reason !== undefined ? { reason: opts.reason } : {}),
    ...(opts.effectiveAt !== undefined ? { effectiveAt: opts.effectiveAt } : {}),
    ...(opts.priorWithdrawalNodeId !== undefined ? { priorWithdrawalNodeId: opts.priorWithdrawalNodeId } : {}),
    ...(opts.successorNodeId !== undefined ? { successorNodeId: opts.successorNodeId } : {}),
  };
  const contentHash = { sha256: computeContentHashSha256(base, LEGACY_JSON_CANONICALIZATION) };
  const node = { ...base, contentHash };
  const nodeId = computeEnvelopeHash(node);
  const sig = ed25519ph.sign(new TextEncoder().encode(nodeId), seed);
  return {
    node,
    nodeId,
    signature: { signature: b64(sig), publicKey: rawToSpkiB64(ed25519.getPublicKey(seed)), algorithm: 'Ed25519ph' },
  };
}

const resolve = (nodes: CarriedLifecycleNode[]) =>
  verifyLifecycleChain(nodes, CONTENT_NODE_ID, PUBLISHER.identifier, { targetPublicKey: rawToSpkiB64(ed25519.getPublicKey(SEED)) });

test('a valid signed withdrawal resolves to withdrawn via the attestation chain', () => {
  const w = buildAttestation({ type: ATTESTATION_WITHDRAWS, createdAt: '2026-06-02T00:00:00.000Z', reason: 'superseded', effectiveAt: '2026-06-02T00:00:00.000Z' });
  const r = resolve([w]);
  assert.equal(r.status, 'withdrawn');
  assert.equal(r.source, 'attestation-chain');
  assert.equal(r.chain.length, 1);
  assert.equal(r.withdrawnReason, 'superseded');
});

test('a FORGED signature is excluded (cannot move status)', () => {
  const w = buildAttestation({ type: ATTESTATION_WITHDRAWS, createdAt: '2026-06-02T00:00:00.000Z' });
  const forged: CarriedLifecycleNode = {
    ...w,
    signature: { ...w.signature!, signature: b64(Uint8Array.from({ length: 64 }, () => 0)) },
  };
  const r = resolve([forged]);
  assert.equal(r.status, 'active');
  assert.equal(r.chain.length, 0, 'a forged node does not enter the chain');
});

test('a node whose hash ≠ stored nodeId is excluded', () => {
  const w = buildAttestation({ type: ATTESTATION_WITHDRAWS, createdAt: '2026-06-02T00:00:00.000Z' });
  const tampered: CarriedLifecycleNode = { ...w, nodeId: 'b' + w.nodeId.slice(1) };
  const r = resolve([tampered]);
  assert.equal(r.status, 'active');
  assert.equal(r.chain.length, 0);
});

test('an attestation targeting a DIFFERENT node is not reachable', () => {
  const w = buildAttestation({ type: ATTESTATION_WITHDRAWS, createdAt: '2026-06-02T00:00:00.000Z', targetNodeId: 'c'.repeat(64) });
  const r = resolve([w]);
  assert.equal(r.status, 'active');
  assert.equal(r.chain.length, 0);
});

test('retention asymmetry (§8.10.3): a non-signer-matched withdrawal is surfaced but does NOT move status', () => {
  // Validly signed by a DIFFERENT key/identity than the content node's publisher.
  const outsiderSeed = Uint8Array.from(Array.from({ length: 32 }, (_u, i) => (i * 7 + 1) & 0xff));
  const w = buildAttestation({ type: ATTESTATION_WITHDRAWS, createdAt: '2026-06-02T00:00:00.000Z', signer: OUTSIDER, seed: outsiderSeed });
  const r = resolve([w]);
  assert.equal(r.chain.length, 1, 'surfaced for transparency');
  assert.equal(r.chain[0].signerMatchesTarget, false);
  assert.equal(r.status, 'active', 'a non-publisher attestation cannot withdraw');
});

test('withdrawn → reinstated resolves to active (latest signer-matched transition wins)', () => {
  const w = buildAttestation({ type: ATTESTATION_WITHDRAWS, createdAt: '2026-06-02T00:00:00.000Z', reason: 'mistake' });
  const re = buildAttestation({ type: ATTESTATION_REINSTATES, createdAt: '2026-06-03T00:00:00.000Z', reason: 'restored', priorWithdrawalNodeId: w.nodeId });
  const r = resolve([re, w]); // order-independent: the resolver sorts by createdAt
  assert.equal(r.status, 'active');
  assert.equal(r.source, 'attestation-chain');
  assert.equal(r.chain.length, 2);
  assert.equal(r.reinstatedReason, 'restored');
});

test('no carried nodes ⇒ an empty active chain (caller falls back to STATE/legacy)', () => {
  const r = resolve([]);
  assert.equal(r.status, 'active');
  assert.equal(r.chain.length, 0);
});

// --- §8.10.1: the order, and the withdrawal a reinstatement names -----------

const at = (second: number) => `2026-06-02T00:00:${String(second).padStart(2, '0')}Z`;
const withdraws = (createdAt: string | null, extra: object = {}) => buildAttestation({ type: ATTESTATION_WITHDRAWS, createdAt, reason: 'a stated reason', ...extra });
const reinstates = (createdAt: string | null, priorWithdrawalNodeId: string, extra: object = {}) =>
  buildAttestation({ type: ATTESTATION_REINSTATES, createdAt, priorWithdrawalNodeId, ...extra });

test('a reinstatement that names the latest withdrawal before it lifts it, through a second round', () => {
  const w1 = withdraws(at(1));
  const r1 = reinstates(at(2), w1.nodeId);
  const w2 = withdraws(at(3));
  const r2 = reinstates(at(4), w2.nodeId);
  assert.equal(resolve([w1, r1]).status, 'active');
  assert.equal(resolve([w1, r1, w2]).status, 'withdrawn');
  const both = resolve([r2, w2, r1, w1]);
  assert.equal(both.status, 'active');
  assert.equal(both.reinstatedAt, at(4));
  assert.equal('unmatchedReinstatements' in both, false);
});

test('a reinstatement that names anything else does not move the status, and is reported', () => {
  const outsiderSeed = SEED.map((b) => b ^ 0x55);
  const w1 = withdraws(at(1));
  const w2 = withdraws(at(2));
  const third = withdraws(at(3), { signer: OUTSIDER, seed: outsiderSeed });
  const named: Array<[string, string]> = [
    ['an earlier withdrawal', w1.nodeId],
    ['a withdrawal the verifier does not hold', 'd'.repeat(64)],
    ['a withdrawal by another signer', third.nodeId],
    ['the record itself', CONTENT_NODE_ID],
    ['the right id in upper case', w2.nodeId.toUpperCase()],
  ];
  for (const [what, prior] of named) {
    const re = reinstates(at(4), prior);
    const r = resolve([w1, w2, third, re]);
    assert.equal(r.status, 'withdrawn', what);
    assert.deepEqual(r.unmatchedReinstatements, [re.nodeId], what);
    assert.equal(r.chain.length, 4, `${what}: it stays in the chain`);
    assert.equal(r.withdrawnAt, at(2), what);
    assert.equal(r.reinstatedAt, undefined, `${what}: no reinstatement counts`);
  }
  assert.equal(resolve([w1, w2, third, reinstates(at(4), w2.nodeId)]).status, 'active', 'the one that names it');
});

test('a reinstatement dated before the withdrawal it names does not lift it', () => {
  const w = withdraws(at(5));
  const early = reinstates(at(4), w.nodeId);
  const r = resolve([w, early]);
  assert.equal(r.status, 'withdrawn');
  assert.deepEqual(r.unmatchedReinstatements, [early.nodeId]);
});

test('createdAt is compared as a time, not as text', () => {
  const whole = '2026-06-02T00:00:00Z';
  const half = '2026-06-02T00:00:00.500Z';
  const w1 = withdraws(whole);
  assert.equal(resolve([w1, reinstates(half, w1.nodeId)]).status, 'active', 'half a second later');
  const w2 = withdraws(half);
  assert.equal(resolve([w2, reinstates(whole, w2.nodeId)]).status, 'withdrawn', 'half a second earlier');
  const w3 = withdraws('2026-06-02T02:00:00+02:00');
  assert.equal(resolve([w3, reinstates(half, w3.nodeId)]).status, 'active', 'an offset');
});

test('two attestations with the same createdAt are ordered by nodeId, lower first', () => {
  const w = withdraws(at(1));
  const seen = new Set<string>();
  for (let i = 0; seen.size < 2 && i < 64; i++) {
    const re = reinstates(at(1), w.nodeId, { reason: `reason ${i}` });
    const expected = w.nodeId < re.nodeId ? 'active' : 'withdrawn';
    assert.equal(resolve([re, w]).status, expected);
    assert.equal(resolve([w, re]).status, expected);
    seen.add(expected);
  }
  assert.equal(seen.size, 2, 'both orders were seen');
});

/** Values of `createdAt` that are not an RFC 3339 date-time; null leaves the member out. */
const UNREADABLE = ['March 2026', '2026-06-02', '2026-06-02T00:00:09', '9', '', null];

test('withdrawn, reinstated, withdrawn again at a time that cannot be read: withdrawn', () => {
  const w1 = withdraws(at(1));
  const r1 = reinstates(at(2), w1.nodeId);
  assert.equal(resolve([w1, r1]).status, 'active', 'control');
  assert.equal(resolve([w1, r1, withdraws(at(3))]).status, 'withdrawn', 'control: a date that can be read');
  for (const createdAt of UNREADABLE) {
    const w2 = withdraws(createdAt, { reason: 'the second reason' });
    for (const order of [[w1, r1, w2], [w2, r1, w1]]) {
      const r = resolve(order);
      assert.equal(r.status, 'withdrawn', JSON.stringify(createdAt));
      assert.equal(r.withdrawnReason, 'the second reason', 'the withdrawal that stands is the one reported');
      assert.equal('unmatchedReinstatements' in r, false, 'the reinstatement names the withdrawal it lifts');
    }
  }
});

test('a withdrawal at a time that cannot be read is not lifted by a reinstatement that names it', () => {
  for (const createdAt of UNREADABLE) {
    const w = withdraws(createdAt);
    const re = reinstates(at(9), w.nodeId);
    const r = resolve([w, re]);
    assert.equal(r.status, 'withdrawn', JSON.stringify(createdAt));
    assert.deepEqual(r.unmatchedReinstatements, [re.nodeId]);
    assert.equal(r.chain.length, 2, 'both stay in the chain');
    assert.equal(r.reinstatedAt, undefined);
  }
});

test('a reinstatement at a time that cannot be read lifts nothing, and is reported', () => {
  const w = withdraws(at(1));
  for (const createdAt of UNREADABLE) {
    const re = reinstates(createdAt, w.nodeId);
    const r = resolve([w, re]);
    assert.equal(r.status, 'withdrawn', JSON.stringify(createdAt));
    assert.deepEqual(r.unmatchedReinstatements, [re.nodeId]);
    assert.equal(r.reinstatedAt, undefined);
    // Neither date can be read, whichever nodeId is the lower.
    for (const other of UNREADABLE) {
      const undated = withdraws(other);
      const both = reinstates(createdAt, undated.nodeId);
      const pair = resolve([undated, both]);
      assert.equal(pair.status, 'withdrawn', JSON.stringify([other, createdAt]));
      assert.deepEqual(pair.unmatchedReinstatements, [both.nodeId]);
    }
    // One that can be read still lifts it.
    assert.equal(resolve([w, re, reinstates(at(2), w.nodeId)]).status, 'active');
  }
});

test('a withdrawal at a time that cannot be read is not replaced by a supersession, whatever its date', () => {
  const supersedes = (createdAt: string | null) => buildAttestation({ type: ATTESTATION_SUPERSEDES, createdAt, successorNodeId: 'f'.repeat(64) });
  assert.equal(resolve([withdraws(at(1)), supersedes(at(2))]).status, 'superseded', 'control: both dates can be read');
  for (const createdAt of UNREADABLE) {
    const w = withdraws(createdAt, { reason: 'the reason that stands' });
    for (const other of [at(2), ...UNREADABLE]) {
      const s = supersedes(other);
      const later = withdraws(at(3));
      for (const chain of [[w, s], [s, w], [w, s, reinstates(at(4), w.nodeId)], [w, s, later, reinstates(at(4), later.nodeId)]]) {
        const r = resolve(chain);
        assert.equal(r.status, 'withdrawn', JSON.stringify([createdAt, other]));
        assert.equal(r.withdrawnReason, 'the reason that stands');
      }
    }
    // The date of the supersession alone takes nothing from the rules for dated nodes.
    assert.equal(resolve([supersedes(createdAt)]).status, 'superseded');
    assert.equal(resolve([supersedes(createdAt), withdraws(at(1))]).status, 'withdrawn');
  }
});

test('a third party\'s withdrawal at a time that cannot be read does not move the status', () => {
  const w = withdraws(at(1));
  const re = reinstates(at(2), w.nodeId);
  const third = withdraws('March 2026', { signer: OUTSIDER, seed: SEED.map((b) => b ^ 0x55) });
  assert.equal(resolve([w, re, third]).status, 'active');
});

// --- §8.8.1: an entry that names the record and does not hold ---------------

test('an entry that names the record and does not hold is listed as failed; one that holds is not', () => {
  const w = withdraws(at(1));
  const signature = w.signature!;
  const zeros = b64(new Uint8Array(64));
  const cases: Array<[string, CarriedLifecycleNode, object]> = [
    ['another nodeId', { ...w, nodeId: 'b'.repeat(64) }, { nodeIdMatches: false, signatureValid: true }],
    ['another reason', { ...w, node: { ...w.node, reason: 'another' } }, { nodeIdMatches: false, signatureValid: false, signatureFailReason: 'signature_mismatch' }],
    ['another signature', { ...w, signature: { ...signature, signature: zeros } }, { nodeIdMatches: true, signatureValid: false, signatureFailReason: 'signature_mismatch' }],
    ['an empty signature', { ...w, signature: { ...signature, signature: '' } }, { nodeIdMatches: true, signatureValid: false, signatureFailReason: 'signature_malformed' }],
    ['an empty publicKey', { ...w, signature: { ...signature, publicKey: '' } }, { nodeIdMatches: true, signatureValid: false, signatureFailReason: 'public_key_malformed' }],
    ['no signature envelope', { node: w.node, nodeId: w.nodeId }, { nodeIdMatches: true, signatureValid: null }],
  ];
  for (const [what, entry, reading] of cases) {
    const r = resolve([entry]);
    assert.deepEqual(r.failedAttestations, [{ nodeId: entry.nodeId, type: ATTESTATION_WITHDRAWS, ...reading }], what);
    assert.equal(r.status, 'active', what);
    assert.equal(r.chain.length, 0, what);
  }
  const held = resolve([w]);
  assert.equal(held.status, 'withdrawn');
  assert.equal('failedAttestations' in held, false);
  assert.equal('otherRecordAttestations' in held, false);
});

test('an entry that names another record is set aside, whether or not it holds', () => {
  const targetNodeId = 'c'.repeat(64);
  const w = withdraws(at(1), { targetNodeId });
  for (const entry of [w, { ...w, nodeId: 'b'.repeat(64) }, { node: w.node, nodeId: w.nodeId }]) {
    const r = resolve([entry]);
    assert.deepEqual(r.otherRecordAttestations, [{ nodeId: entry.nodeId, type: ATTESTATION_WITHDRAWS, targetNodeId }]);
    assert.equal('failedAttestations' in r, false);
    assert.equal(r.status, 'active');
  }
});

// §8.10.1, "signer-matched": with the package not at hand no signer is known, and an
// attestation counts by the record's own key.
test('with no signer identifier, an attestation counts when the record\'s own key signed it', () => {
  const otherSeed = SEED.map((b) => b ^ 0xff);
  const targetPublicKey = rawToSpkiB64(ed25519.getPublicKey(SEED));
  const w = { type: ATTESTATION_WITHDRAWS, createdAt: '2026-06-01T00:00:00.000Z', reason: 'a stated reason' };
  const read = (carried: CarriedLifecycleNode[], binding = { targetPublicKey } as { targetPublicKey?: string }) =>
    verifyLifecycleChain(carried, CONTENT_NODE_ID, null, binding);

  const own = buildAttestation(w);
  assert.equal(read([own]).status, 'withdrawn');
  assert.equal(read([own]).chain[0].signerMatchesTarget, true);
  assert.equal(read([buildAttestation({ ...w, signer: OUTSIDER })]).status, 'withdrawn', 'the key decides, whatever signer the node names');

  const other = read([buildAttestation({ ...w, seed: otherSeed })]);
  assert.equal(other.status, 'active', 'another key');
  assert.equal(other.chain.length, 1, 'surfaced in the chain');
  assert.equal(other.chain[0].signerMatchesTarget, false);
  assert.equal(read([own], {}).status, 'active', 'no key supplied for the record');

  // The other conditions stay.
  assert.equal(read([buildAttestation({ ...w, reason: undefined })]).status, 'active', 'a required field absent');
  assert.equal(read([buildAttestation({ ...w, targetNodeId: 'b'.repeat(64) })]).status, 'active', 'another record');
  assert.equal(read([{ ...own, nodeId: 'c'.repeat(64) }]).failedAttestations?.length, 1, 'another nodeId');
  const lift = (priorWithdrawalNodeId: string) =>
    buildAttestation({ type: ATTESTATION_REINSTATES, createdAt: '2026-06-02T00:00:00.000Z', reason: 'restored', priorWithdrawalNodeId });
  assert.equal(read([own, lift(own.nodeId)]).status, 'active', 'a reinstatement that names it');
  assert.equal(read([own, lift('d'.repeat(64))]).status, 'withdrawn', 'one that names another');
});

// What a caller can pass for the list and its entries (spec §8.8.1): an entry that holds
// no attestation node names no record.
test('an entry with no node is set aside and counted, and the others still count', () => {
  const w = withdraws(at(1));
  const none = [null, undefined, 5, 'x', {}, { node: null, nodeId: w.nodeId }, { nodeId: w.nodeId, signature: w.signature }];
  for (const entry of none) {
    const alone = resolve([entry as unknown as CarriedLifecycleNode]);
    assert.deepEqual(alone, { ...resolve([]), entriesWithoutNode: 1 }, JSON.stringify(entry));
  }
  const beside = resolve([...none, w] as CarriedLifecycleNode[]);
  assert.equal(beside.status, 'withdrawn');
  assert.equal(beside.entriesWithoutNode, none.length);
  assert.equal('failedAttestations' in beside, false);
  assert.equal('otherRecordAttestations' in beside, false);
  assert.equal('entriesWithoutNode' in resolve([w]), false, 'absent when there is none');
  assert.equal('entriesWithoutNode' in resolve([]), false);
});

test('a node that is no object names no record; one that names the record with no nodeId or signature fails', () => {
  const w = withdraws(at(1));
  for (const node of ['x', []]) {
    const r = resolve([{ node, nodeId: w.nodeId } as unknown as CarriedLifecycleNode]);
    assert.equal(r.otherRecordAttestations?.length, 1, JSON.stringify(node));
    assert.equal('entriesWithoutNode' in r, false);
  }
  for (const entry of [{ node: w.node, signature: w.signature }, { ...w, signature: null }, { ...w, signature: 'x' }]) {
    const r = resolve([entry as unknown as CarriedLifecycleNode]);
    assert.equal(r.failedAttestations?.length, 1, JSON.stringify(entry).slice(0, 80));
  }
});

test('a list that is no array, and a lone attestation with no node, throw MalformedAttestationError', () => {
  const w = withdraws(at(1));
  const named = (err: unknown): boolean => err instanceof MalformedAttestationError && err.name === 'MalformedAttestationError';
  for (const carried of [null, undefined, {}, 'x', 5, w]) {
    assert.throws(() => resolve(carried as unknown as CarriedLifecycleNode[]), named, JSON.stringify(carried)?.slice(0, 40));
  }
  for (const carried of [null, undefined, {}, { node: null, nodeId: w.nodeId }, 5]) {
    assert.throws(() => checkAttestationNode(carried as unknown as CarriedLifecycleNode), named, JSON.stringify(carried));
  }
});
