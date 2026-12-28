// Which results reject a node (specification §9.1.1): the exported table against the
// specification's own, row by row, and `rejectingChecks` over one result at a time.
//
// No fixture: SPEC_ROWS is the table of specification v0.1.21 §9.1.1, copied cell by
// cell, and every result below is built here.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  BLOB_REF_VERIFY_REASONS,
  CAPTURE_METHOD_VOCAB_STATUSES,
  CONTENT_HASH_STATUSES,
  KEY_TRUST_STATUSES,
  REJECTING_RESULTS,
  RFC3161_FAIL_REASONS,
  RFC3161_REASON_STATUS,
  SIGNATURE_FAIL_REASONS,
  SIGNER_IDENTITY_CHECK_STATUSES,
  SIGNING_KEY_ID_CONSISTENCY_STATUSES,
  rejectingChecks,
  type RejectingCheck,
  type VerifyResult,
} from './index.ts';

/** [check, rejects the node, reported], as the specification prints them. */
const SPEC_ROWS: ReadonlyArray<readonly [string, string, string]> = [
  ['Before #1: reading the file (§8.2)', 'the bytes are not valid UTF-8; the text is not valid JSON; the JSON text repeats a member name within an object; a string or a member name in the package holds an unpaired surrogate', "an unpaired surrogate in a view's members outside the package; a noncharacter"],
  ['#1 Envelope integrity', '`altered`', '`verified`; `unavailable` (the package is not at hand, so its hash was not recomputed)'],
  ['#2 Signature', 'no signature is supplied; `unsupported_algorithm`; `signature_malformed`; `public_key_malformed`; `signature_mismatch`', 'the signature verifies'],
  ['#3 Content canonicalization rule', 'never', '`ok`; `implicit`; `unknown_canonicalization_rule`'],
  ['#4 Content hash', '`content_hash_mismatch`', '`ok`; `legacy_relabeled` (a pre-v0.1 package, §8.2); `contentHash_no_supported_algorithm`; `unresolved_rule` (check #3 resolved no rule); `content_bytes_unavailable`'],
  ['#5 Trust registry (§8.3.3)', '`revoked`; `deprecated_invalid`; `unknown_status`; `unknown_key`', '`active`; `deprecated_valid`; `registry_unavailable`; `legacy_embedded`; `self_certified`'],
  ['#6 `signingKeyId`', '`signingKeyId_mismatch`', '`ok`; `kid_absent`; `signingKeyId_absent`'],
  ['#7 Timestamp', '`failed`', '`verified`; `unconfirmed`; `absent`'],
  ['#8 Transparency log', '`failed`', '`included`; `matched`; `unconfirmed`; `absent`'],
  ['#9 BlobRef, for each reference', '`invalid_ref`; `size_mismatch`; `hash_mismatch`', 'the bytes match; `fetch_failed`'],
  ['#10 Lifecycle (§8.10)', 'a carried lifecycle attestation names this node, and its hash differs, its signature does not verify, or its signature is missing or empty', '`active`; `withdrawn`; `superseded`; `reinstatement_unmatched`; an attestation that is set aside or is not signer-matched'],
  ['#11 `captureMethod` label', 'never', 'the label as the package states it'],
  ['#12 `type`', 'never', '`ok`; `implicit`; `unknown_type`'],
  ['#13 `nodeId`', 'never', 'the recomputed `nodeId`; `unknown_target_node`'],
  ['#14 Signer identity', '`signer_identity_mismatch`; `key_derived_mismatch`', '`ok`; `key_derived_match`; `no_signer`; `no_registry_identity`'],
  ['#15 `captureMethod` vocabulary', '`captureMethod_unknown`', '`ok`; `no_capture_method`; `producerProfile_bundle_unresolved`'],
  ['#16 Content-profile label', 'never', '`ok`; `contentProfile_absent`; `contentProfile_unknown`; `contentProfile_inconsistent`'],
  ['#17 Content-profile system prompt', 'never', '`ok`; `skillText_absent`; `not_applicable`'],
];

/** The names this package gives the results the specification states in words. */
const NAMED: Readonly<Record<string, readonly string[]>> = {
  never: [],
  'the bytes are not valid UTF-8': ['not_utf8'],
  'the text is not valid JSON': ['not_json'],
  'the JSON text repeats a member name within an object': ['repeated_member_name'],
  'a string or a member name in the package holds an unpaired surrogate': ['unpaired_surrogate'],
  "an unpaired surrogate in a view's members outside the package": ['unpaired_surrogate_outside_package'],
  'a noncharacter': ['noncharacter'],
  'no signature is supplied': ['no_signature'],
  'the signature verifies': ['verified'],
  'the bytes match': ['ok'],
  'a carried lifecycle attestation names this node, and its hash differs, its signature does not verify, or its signature is missing or empty': ['node_id_mismatch', 'signature_invalid', 'unsigned'],
  'an attestation that is set aside or is not signer-matched': ['set_aside', 'not_signer_matched'],
  'the label as the package states it': ['stated'],
  'the recomputed `nodeId`': ['recomputed'],
};

const keyOf = (cell: string): string => (cell.startsWith('Before #1') ? 'before #1' : cell.split(' ')[0]);

const statusesOf = (cell: string): string[] =>
  cell.split('; ').flatMap((phrase) => {
    const code = /^`([^`]+)`/.exec(phrase);
    if (code) return [code[1]];
    assert.ok(Object.hasOwn(NAMED, phrase), `no name for the specification's words: ${phrase}`);
    return [...NAMED[phrase]];
  });

test('the table holds every row of §9.1.1 and no other', () => {
  assert.deepEqual(Object.keys(REJECTING_RESULTS), SPEC_ROWS.map(([check]) => keyOf(check)));
  assert.equal(SPEC_ROWS.length, 18);
});

test('each row gives each status the answer §9.1.1 gives it', () => {
  for (const [check, rejects, reported] of SPEC_ROWS) {
    const expected = Object.fromEntries([
      ...statusesOf(rejects).map((s) => [s, 'rejects']),
      ...statusesOf(reported).map((s) => [s, 'reported']),
    ]);
    assert.deepEqual({ ...REJECTING_RESULTS[keyOf(check) as keyof typeof REJECTING_RESULTS] }, expected, check);
  }
});

test('every status this package can return for a check is in its row', () => {
  const has = (check: keyof typeof REJECTING_RESULTS, statuses: readonly string[]) => {
    for (const s of statuses) assert.ok(Object.hasOwn(REJECTING_RESULTS[check], s), `${check} ${s}`);
  };
  has('#2', SIGNATURE_FAIL_REASONS);
  has('#4', CONTENT_HASH_STATUSES);
  has('#5', KEY_TRUST_STATUSES);
  has('#6', SIGNING_KEY_ID_CONSISTENCY_STATUSES);
  has('#9', BLOB_REF_VERIFY_REASONS);
  has('#14', SIGNER_IDENTITY_CHECK_STATUSES);
  has('#15', CAPTURE_METHOD_VOCAB_STATUSES);
});

// Specification §9.2 check #7, the `failed` and `unconfirmed` items.
const SPEC_TIMESTAMP_FAILED = ['parse_error', 'imprint_mismatch', 'no_message_digest', 'content_not_bound', 'signature_invalid', 'no_signing_cert', 'eku_not_timestamping', 'genTime_outside_validity', 'chain_signature_invalid'];
const SPEC_TIMESTAMP_UNCONFIRMED = ['unexpected_algorithm', 'untrusted_root', 'chain_incomplete', 'chain_algorithm_unsupported', 'chain_outside_validity'];

test('each timestamp reason gives the status §9.2 check #7 gives it', () => {
  const by = (status: string) => RFC3161_FAIL_REASONS.filter((r) => RFC3161_REASON_STATUS[r] === status).sort();
  assert.deepEqual(by('failed'), [...SPEC_TIMESTAMP_FAILED].sort());
  assert.deepEqual(by('unconfirmed'), [...SPEC_TIMESTAMP_UNCONFIRMED].sort());
  assert.deepEqual(Object.keys(RFC3161_REASON_STATUS).sort(), [...RFC3161_FAIL_REASONS].sort());
});

/** A result no check of which rejects; each test changes one field. */
function clean(): VerifyResult {
  return {
    hashMatch: true,
    envelopeIntegrity: { status: 'verified' },
    recomputedHash: 'a'.repeat(64),
    nodeId: 'a'.repeat(64),
    signatureValid: true,
    hasSigning: true,
    rekorVerified: null,
    rekorDetails: null,
    rekorInclusion: null,
    rekorTime: { status: 'absent' },
    rekorCheck: { status: 'absent' },
    hasRekor: false,
    hasTimestamp: false,
    rfc3161: null,
    keyTrust: { status: 'active', verified: true },
    blobRefsVerified: null,
    blobRefs: [],
    contentCanonicalization: { status: 'ok' } as VerifyResult['contentCanonicalization'],
    contentHash: { status: 'ok' } as VerifyResult['contentHash'],
    typeResolution: { status: 'ok' } as VerifyResult['typeResolution'],
    signerIdentity: { status: 'ok' },
    signingKeyIdConsistency: { status: 'ok' },
    captureMethodVocab: { status: 'ok' } as VerifyResult['captureMethodVocab'],
    contentProfile: { status: 'ok' } as VerifyResult['contentProfile'],
    systemPrompt: { status: 'ok' } as VerifyResult['systemPrompt'],
    lifecycle: { status: 'active', source: 'none', chain: [] },
  };
}

const over = (change: object): RejectingCheck[] => rejectingChecks({ ...clean(), ...change } as VerifyResult);
const stamp = (reason?: string) => ({ hasTimestamp: true, rfc3161: { verified: false, ...(reason ? { reason } : {}) } });
const ref = (field: string, reason?: string) => ({ field, ref: 'r', url: 'u', size: 1, contentType: 't', ok: false, ...(reason ? { reason } : {}) });

test('a result with no rejecting check gives an empty list', () => {
  assert.deepEqual(rejectingChecks(clean()), []);
});

test('each status-valued check is listed for exactly the statuses its row rejects', () => {
  const fields = {
    '#1': 'envelopeIntegrity',
    '#3': 'contentCanonicalization',
    '#4': 'contentHash',
    '#5': 'keyTrust',
    '#6': 'signingKeyIdConsistency',
    '#8': 'rekorCheck',
    '#12': 'typeResolution',
    '#14': 'signerIdentity',
    '#15': 'captureMethodVocab',
    '#16': 'contentProfile',
    '#17': 'systemPrompt',
  } as const;
  for (const [check, field] of Object.entries(fields) as Array<[keyof typeof fields, string]>) {
    for (const [status, answer] of Object.entries(REJECTING_RESULTS[check])) {
      assert.deepEqual(over({ [field]: { status } }), answer === 'rejects' ? [{ check, field, status }] : [], `${check} ${status}`);
    }
    if (check !== '#1' && check !== '#8') assert.deepEqual(over({ [field]: null }), [], `${check} with no result`);
  }
});

test('check #2: no signature, and each reason a signature fails', () => {
  const field = 'signatureValid';
  assert.deepEqual(over({ signatureValid: null, hasSigning: false }), [{ check: '#2', field, status: 'no_signature' }]);
  for (const reason of SIGNATURE_FAIL_REASONS) {
    assert.deepEqual(over({ signatureValid: false, signatureFailReason: reason }), [{ check: '#2', field, status: reason }]);
  }
  assert.deepEqual(over({ signatureValid: false }), [{ check: '#2', field, status: 'signature_mismatch' }]);
});

test('check #7: a token is listed only when its reason reads failed', () => {
  for (const reason of RFC3161_FAIL_REASONS) {
    const listed = RFC3161_REASON_STATUS[reason] === 'failed' ? [{ check: '#7', field: 'rfc3161', status: 'failed' }] : [];
    assert.deepEqual(over(stamp(reason)), listed, reason);
  }
  assert.deepEqual(over({ hasTimestamp: true, rfc3161: { verified: true } }), []);
  assert.deepEqual(over({ hasTimestamp: true, rfc3161: null }), [], 'not evaluated');
  assert.deepEqual(over(stamp()), [], 'no reason');
  assert.deepEqual(over(stamp('toString')), [], 'a reason the map does not hold');
});

test('check #9: one entry for each reference that fails, by its reason', () => {
  assert.deepEqual(
    over({ blobRefs: [ref('output', 'hash_mismatch'), ref('prompt', 'fetch_failed'), ref('trace', 'size_mismatch'), ref('dataSources'), { ...ref('x'), ok: true }] }),
    [
      { check: '#9', field: 'blobRefs.output', status: 'hash_mismatch' },
      { check: '#9', field: 'blobRefs.trace', status: 'size_mismatch' },
    ],
  );
  assert.deepEqual(over({ blobRefs: [ref('output', 'invalid_ref')] }), [{ check: '#9', field: 'blobRefs.output', status: 'invalid_ref' }]);
});

test('check #10: each carried attestation that names the record and does not hold', () => {
  const failed = (nodeIdMatches: boolean, signatureValid: boolean | null) => ({ nodeId: 'b'.repeat(64), type: 'attestation/withdraws/v1', nodeIdMatches, signatureValid });
  const read = (...failedAttestations: object[]) =>
    over({ lifecycle: { ...clean().lifecycle, failedAttestations } }).map((c) => `${c.check} ${c.field} ${c.status}`);
  const at = (i: number) => `#10 lifecycle.failedAttestations[${i}]`;
  assert.deepEqual(read(failed(false, true)), [`${at(0)} node_id_mismatch`]);
  assert.deepEqual(read(failed(true, false)), [`${at(0)} signature_invalid`]);
  assert.deepEqual(read(failed(true, null)), [`${at(0)} unsigned`]);
  assert.deepEqual(read(failed(true, false), failed(false, false)), [`${at(0)} signature_invalid`, `${at(1)} node_id_mismatch`, `${at(1)} signature_invalid`]);
  for (const status of ['withdrawn', 'superseded']) assert.deepEqual(over({ lifecycle: { ...clean().lifecycle, status } }), []);
  const reported = { unmatchedReinstatements: ['c'.repeat(64)], otherRecordAttestations: [{ nodeId: 'd'.repeat(64), type: 't' }] };
  assert.deepEqual(over({ lifecycle: { ...clean().lifecycle, ...reported } }), []);
});

test('several rejecting checks are listed in the order of their numbers', () => {
  const r = over({
    envelopeIntegrity: { status: 'altered' },
    signatureValid: false,
    signatureFailReason: 'signature_mismatch',
    keyTrust: { status: 'revoked', verified: false },
    rekorCheck: { status: 'failed', reason: 'root_mismatch' },
    signerIdentity: { status: 'signer_identity_mismatch' },
    ...stamp('parse_error'),
  });
  assert.deepEqual(r.map((c) => c.check), ['#1', '#2', '#5', '#7', '#8', '#14']);
});
