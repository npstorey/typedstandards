// The results that fail a record on this site (spec §9.2), each on a captured or
// minted bundle that does not fail before the one change named beside it.
//
// The captures are `__fixtures__/q15-255b8e.json` and `q15-d67b8e.json` (their README
// gives the capture), run through the full verify flow in bundle mode, offline.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { REJECTING_RESULTS, RFC3161_FAIL_REASONS, RFC3161_REASON_STATUS, type RejectingResultsRow, type VerifyResult } from '@typedstandards/verify-core';
import * as signals from './trust-signal.ts';
import { resolveInput, rollupVerdict, verifyResolved, presentVerification, type Presentation } from './verify-flow.ts';

type Json = Record<string, unknown>;

const captured = (name: string): Json =>
  JSON.parse(readFileSync(new URL(`./__fixtures__/${name}.json`, import.meta.url), 'utf8')) as Json;

/** What the page shows for one bundle, with every request refused. */
async function shown(bundle: Json): Promise<Presentation> {
  const real = globalThis.fetch;
  globalThis.fetch = (async () => {
    throw new Error('bundle mode requests nothing');
  }) as typeof fetch;
  try {
    const resolved = await resolveInput('bundle', JSON.stringify(bundle));
    const { input, result } = await verifyResolved(resolved);
    return presentVerification(resolved, input, result);
  } finally {
    globalThis.fetch = real;
  }
}

/** The tier of one check's row, and whether the record fails. */
const read = (p: Presentation, num: string) => ({
  row: p.rows.find((r) => r.num === num)?.signal.tier,
  fails: p.verdict.headline === 'Verification failed',
});

test('check #8: a proof that does not hold for the record fails it; one that is incomplete does not', async () => {
  const bundle = captured('q15-255b8e');
  const other = captured('q15-d67b8e');
  const proof = JSON.parse(bundle['rekorInclusionProof'] as string) as Json;
  assert.deepEqual(read(await shown(bundle), '8'), { row: 'verified', fails: false });
  assert.deepEqual(read(await shown({ ...bundle, rekorInclusionProof: proof }), '8'), { row: 'verified', fails: false }, 'the proof as an object');

  const { rekorEntryId, rekorEntryBody, rekorInclusionProof } = other;
  assert.deepEqual(read(await shown({ ...bundle, rekorEntryId, rekorEntryBody, rekorInclusionProof }), '8'), { row: 'alarm', fails: true }, 'another record\'s entry');
  const longer = JSON.stringify({ ...proof, treeSize: (proof['treeSize'] as number) + 1 });
  assert.deepEqual(read(await shown({ ...bundle, rekorInclusionProof: longer }), '8'), { row: 'alarm', fails: true }, 'another tree size');

  assert.deepEqual(read(await shown({ ...bundle, rekorInclusionProof: '{}' }), '8'), { row: 'attention', fails: false }, '{} as the proof');
  const noLogFields = Object.fromEntries(Object.entries(bundle).filter(([k]) => !k.startsWith('rekor')));
  assert.deepEqual(read(await shown(noLogFields), '8'), { row: undefined, fails: false }, 'no log field');
});

test('check #5: a key the document does not list, or lists with an undefined status, fails the record', async () => {
  const bundle = captured('q15-d67b8e');
  const registry = bundle['trustRegistry'] as { keys: Json[] };
  const listing = (change: Json) => shown({ ...bundle, trustRegistry: { ...registry, keys: registry.keys.map((k) => ({ ...k, ...change })) } });
  assert.deepEqual(read(await listing({}), '5'), { row: 'attention', fails: false });
  assert.deepEqual(read(await listing({ kid: 'platform:another' }), '5'), { row: 'alarm', fails: true }, 'another kid');
  assert.deepEqual(read(await listing({ status: 'Active' }), '5'), { row: 'alarm', fails: true }, 'an undefined status');
  assert.deepEqual(read(await listing({ status: 'revoked' }), '5'), { row: 'alarm', fails: true }, 'revoked');
  assert.deepEqual(read(await shown({ ...bundle, trustRegistry: { ...registry, keys: [] } }), '5'), { row: 'alarm', fails: true }, 'an empty list');
  assert.deepEqual(read(await shown({ ...bundle, trustRegistry: { keys: 'none' } }), '5'), { row: 'attention', fails: false }, 'not a list of keys');
});

test('check #10: a carried event that names the record and does not hold fails it; one naming another record does not', async () => {
  const bundle = captured('q15-d67b8e');
  const [withdrawal, reinstatement] = bundle['lifecycleAttestations'] as [Json, Json];
  const carrying = async (...entries: Json[]) => read(await shown({ ...bundle, lifecycleAttestations: entries }), '10');
  assert.deepEqual(await carrying(withdrawal, reinstatement), { row: 'normal', fails: false }, 'as captured');
  const node = withdrawal['node'] as Json;
  assert.deepEqual(await carrying({ ...withdrawal, nodeId: 'b'.repeat(64) }), { row: 'alarm', fails: true }, 'another nodeId');
  assert.deepEqual(await carrying({ ...withdrawal, signature: reinstatement['signature'] }), { row: 'alarm', fails: true }, 'another signature');
  assert.deepEqual(await carrying({ node, nodeId: withdrawal['nodeId'] }), { row: 'alarm', fails: true }, 'no signature');
  assert.deepEqual(await carrying({ ...withdrawal, node: { ...node, targetNodeId: 'c'.repeat(64) } }), { row: 'attention', fails: false }, 'another record');
});

test('check #10: a reinstatement with no withdrawal before it to lift is reported and does not fail the record', async () => {
  const bundle = captured('q15-d67b8e');
  const [, reinstatement] = bundle['lifecycleAttestations'] as [Json, Json];
  const p = await shown({ ...bundle, lifecycleAttestations: [reinstatement] });
  assert.deepEqual(read(p, '10'), { row: 'attention', fails: false });
  assert.ok(p.rows.find((r) => r.num === '10')!.math.some((m) => m.label === 'Reinstatement set aside' && m.full === reinstatement['nodeId']));
});

test('check #4: a contentHash whose sha256 is not a string fails the record, and the page still reads it', async () => {
  const bundle = captured('q15-d67b8e');
  const pkg = bundle['package'] as Json;
  assert.deepEqual(read(await shown(bundle), '4'), { row: 'verified', fails: false }, 'as captured');
  assert.deepEqual(read(await shown({ ...bundle, package: { ...pkg, contentHash: { sha256: 5 } } }), '4'), { row: 'alarm', fails: true });
});

test('check #2: a record supplied with no signature is rejected, under the headline "Not signed"', async () => {
  const { signature, ...unsigned } = captured('q15-d67b8e');
  assert.ok(signature);
  const { package: _package, packageUrl: _packageUrl, ...noPackage } = unsigned;
  for (const [what, bundle] of Object.entries({ 'no member': unsigned, null: { ...unsigned, signature: null }, 'no package either': noPackage })) {
    const { verdict, rows } = await shown(bundle);
    assert.equal(verdict.headline, 'Not signed', what);
    assert.equal(verdict.tier, 'alarm', what);
    assert.match(verdict.detail ?? '', /^No signature was supplied/, what);
    const row = rows.find((r) => r.num === '2')!;
    assert.equal(row.signal.label, 'Not signed', what);
    assert.equal(row.signal.tier, 'alarm', what);
    assert.match(row.signal.detail ?? '', /^No signature was supplied/, what);
  }
});

// The tiers of trust-signal.ts and the headline, held to verify-core's table of
// specification §9.1.1 over every status of every check.

const rejecting = (check: RejectingResultsRow): string[] =>
  Object.entries(REJECTING_RESULTS[check]).filter(([, answer]) => answer === 'rejects').map(([status]) => status).sort();
const alarming = (table: Record<string, { tier: string }>): string[] =>
  Object.entries(table).filter(([, signal]) => signal.tier === 'alarm').map(([status]) => status).sort();

test('each table of trust-signal.ts alarms on the statuses §9.1.1 rejects, and on no other', () => {
  const tables: Array<[RejectingResultsRow, Record<string, { tier: string }>]> = [
    ['#3', signals.CONTENT_CANONICALIZATION_SIGNALS],
    ['#4', signals.CONTENT_HASH_SIGNALS],
    ['#5', signals.KEY_TRUST_SIGNALS],
    ['#6', signals.SIGNING_KEY_ID_SIGNALS],
    ['#7', signals.TIMESTAMP_SIGNALS],
    ['#8', signals.REKOR_SIGNALS],
    ['#9', signals.BLOB_REF_REASON_SIGNALS],
    ['#12', signals.TYPE_RESOLUTION_SIGNALS],
    ['#14', signals.SIGNER_IDENTITY_SIGNALS],
    ['#15', signals.CAPTURE_METHOD_VOCAB_SIGNALS],
    ['#16', signals.CONTENT_PROFILE_SIGNALS],
    ['#17', signals.SYSTEM_PROMPT_SIGNALS],
  ];
  for (const [check, table] of tables) assert.deepEqual(alarming(table), rejecting(check), check);
  // Tables keyed by a verdict and not by a status: no signature, and one that fails.
  assert.deepEqual(alarming(signals.SIGNATURE_SIGNALS), ['false', 'null']);
  assert.deepEqual(alarming(signals.LIFECYCLE_ATTESTATION_NODE_ID_SIGNALS), ['false']);
  assert.deepEqual(alarming(signals.LIFECYCLE_ATTESTATION_SIGNATURE_SIGNALS), ['false', 'null']);
  assert.deepEqual(alarming(signals.LIFECYCLE_STATE_SIGNALS), []);
});

test('the headline fails for each status §9.1.1 rejects, and for no other', async () => {
  const resolved = await resolveInput('bundle', JSON.stringify(captured('q15-255b8e')));
  const { result } = await verifyResolved(resolved);
  const headline = (change: object): string => rollupVerdict({ ...result, ...change } as VerifyResult).headline;
  assert.notEqual(headline({}), 'Verification failed');
  const fields: Array<[RejectingResultsRow, string]> = [
    ['#1', 'envelopeIntegrity'],
    ['#3', 'contentCanonicalization'],
    ['#4', 'contentHash'],
    ['#5', 'keyTrust'],
    ['#6', 'signingKeyIdConsistency'],
    ['#8', 'rekorCheck'],
    ['#12', 'typeResolution'],
    ['#14', 'signerIdentity'],
    ['#15', 'captureMethodVocab'],
    ['#16', 'contentProfile'],
    ['#17', 'systemPrompt'],
  ];
  for (const [check, field] of fields) {
    for (const [status, answer] of Object.entries(REJECTING_RESULTS[check])) {
      assert.equal(headline({ [field]: { status } }) === 'Verification failed', answer === 'rejects', `${check} ${status}`);
    }
  }
  for (const reason of RFC3161_FAIL_REASONS) {
    const fails = headline({ hasTimestamp: true, rfc3161: { verified: false, reason } }) === 'Verification failed';
    assert.equal(fails, RFC3161_REASON_STATUS[reason] === 'failed', `#7 ${reason}`);
  }
  // The two answers of check #2 with no signature that verifies.
  assert.equal(headline({ signatureValid: false, signatureFailReason: 'signature_mismatch' }), 'Verification failed');
  assert.equal(headline({ signatureValid: null, hasSigning: false }), 'Not signed');
});
