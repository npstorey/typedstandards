// How each check's result reads (typedstandards#109 G0 D3). `verify` exits 1 when
// any check reads `alarm`; `attention` readings print on stderr and do not fail.
//
// Which statuses read alarm comes from verify-core's REJECTING_RESULTS, the table of
// specification §9.1.1 (`rejectingTiers`). The other tiers are COPIED from
// typedstandards.org's verifier, apps/web/src/lib/trust-signal.ts, the table named
// beside each map below; readings.test.ts compares every tier with the site's. Each map
// is keyed by verify-core's status union, so a status verify-core adds fails this file's
// typecheck until it is classified.
//
// Checks #7 (an RFC 3161 token) and #8 (a transparency-log inclusion proof) arise on
// the commitment view a host serves (typedstandards#166). verify-core checks both
// offline, and check #8 checks that the carried entry body is this record's entry.
// A proof that does not hold fails the record (§9.2 checks #7 and #8). `verify` does
// not give verify-core the view's log entry id, since verify-core would fetch that
// entry from the log; the log's copy of the entry is reported not checked, and check #8's hash parity (`rekorVerified`) reads null: not confirmed,
// never confirmed or failed.

import {
  checkAttestationNode,
  isKeyDerivedIdentifier,
  verifyAttestationNode,
  ATTESTATION_AUTHORIZATION_RULES,
  REJECTING_RESULTS,
  RFC3161_REASON_STATUS,
  type AttestationAuthorizationStatus,
  type AttestationCheck,
  type BlobRefVerifyReason,
  type CaptureMethodVocabStatus,
  type ContentCanonicalizationStatus,
  type ContentHashStatus,
  type ContentProfileStatus,
  type KeyTrustStatus,
  type LifecycleTarget,
  type RejectingResultsRow,
  type RekorCheckStatus,
  type Rfc3161FailReason,
  type SignerIdentityCheckStatus,
  type SigningKeyIdConsistencyStatus,
  type SystemPromptStatus,
  type TypeResolutionStatus,
  type VerifyResult,
} from '@typedstandards/verify-core';

export type Tier = 'verified' | 'normal' | 'attention' | 'alarm';

/** One check's reading: its specification number, the result field, its status, and the tier. */
export interface Reading {
  check: string;
  field: string;
  status: string;
  tier: Tier;
}

type RejectingStatus<K extends RejectingResultsRow> = {
  [S in keyof (typeof REJECTING_RESULTS)[K]]: (typeof REJECTING_RESULTS)[K][S] extends 'rejects' ? S : never;
}[keyof (typeof REJECTING_RESULTS)[K]];

/** Each status of the check that rejects the node, at `alarm`. */
function rejectingTiers<K extends RejectingResultsRow>(check: K): Record<RejectingStatus<K>, 'alarm'> {
  const rejecting = Object.entries(REJECTING_RESULTS[check]).filter(([, answer]) => answer === 'rejects');
  return Object.fromEntries(rejecting.map(([status]) => [status, 'alarm'])) as Record<RejectingStatus<K>, 'alarm'>;
}

// ENVELOPE_INTEGRITY_* and resolveEnvelopeIntegrity.
const ENVELOPE_INTEGRITY = {
  ...rejectingTiers('#1'),
  verified: 'verified',
  'unavailable:private': 'normal',
  'unavailable:unfetchable': 'attention',
} as const satisfies Record<string, Tier>;

// SIGNATURE_SIGNALS.
const SIGNATURE = { true: 'verified', false: rejectingTiers('#2').signature_mismatch, null: rejectingTiers('#2').no_signature } as const satisfies Record<string, Tier>;

// CONTENT_CANONICALIZATION_SIGNALS.
const CONTENT_CANONICALIZATION: Record<ContentCanonicalizationStatus, Tier> = {
  ok: 'verified',
  implicit: 'normal',
  unknown_canonicalization_rule: 'attention',
};

// CONTENT_HASH_SIGNALS.
const CONTENT_HASH: Record<ContentHashStatus, Tier> = {
  ...rejectingTiers('#4'),
  ok: 'verified',
  legacy_relabeled: 'normal',
  unresolved_rule: 'attention',
  contentHash_no_supported_algorithm: 'attention',
  content_bytes_unavailable: 'attention',
};

// KEY_TRUST_SIGNALS.
const KEY_TRUST: Record<KeyTrustStatus, Tier> = {
  ...rejectingTiers('#5'),
  active: 'verified',
  deprecated_valid: 'normal',
  registry_unavailable: 'attention',
  legacy_embedded: 'normal',
  self_certified: 'normal',
};

// SIGNING_KEY_ID_SIGNALS.
const SIGNING_KEY_ID: Record<SigningKeyIdConsistencyStatus, Tier> = {
  ...rejectingTiers('#6'),
  ok: 'verified',
  signingKeyId_absent: 'attention',
  kid_absent: 'normal',
};

// TIMESTAMP_SIGNALS.
const TIMESTAMP = { ...rejectingTiers('#7'), verified: 'verified', unconfirmed: 'attention', absent: 'normal' } as const satisfies Record<string, Tier>;

/**
 * Check #7's reading of a token that did not verify, by its reason: the tier of the
 * status verify-core's RFC3161_REASON_STATUS gives the reason. readings.test.ts
 * compares it with the site's TIMESTAMP_FAILURE_CLASS.
 */
export const TIMESTAMP_REASON_TIERS = Object.fromEntries(
  Object.entries(RFC3161_REASON_STATUS).map(([reason, status]) => [reason, TIMESTAMP[status]]),
) as Readonly<Record<Rfc3161FailReason, Tier>>;

// REKOR_SIGNALS, trust-signal.ts.
const REKOR: Record<RekorCheckStatus, Tier> = { ...rejectingTiers('#8'), included: 'verified', matched: 'verified', unconfirmed: 'attention', absent: 'normal' };

/** The tier of check #8's `included` reading: an inclusion proof and its signed
 *  checkpoint that verify offline. Set here only. */
export const REKOR_INCLUDED_TIER: Tier = REKOR.included;

// BLOB_REF_REASON_SIGNALS (a reference that verifies reads `verified`, BLOB_REFS_SIGNALS).
const BLOB_REF_REASON: Record<BlobRefVerifyReason, Tier> = {
  ...rejectingTiers('#9'),
  fetch_failed: 'attention',
};

// LIFECYCLE_ATTESTATION_NODE_ID_SIGNALS and LIFECYCLE_ATTESTATION_SIGNATURE_SIGNALS.
const LIFECYCLE_NODE_ID = { true: 'verified', false: rejectingTiers('#10').node_id_mismatch } as const satisfies Record<string, Tier>;
// A carried node that names the record and has no signature is not one the signer made
// (spec §8.8.1), so it reads as one whose signature does not verify.
const LIFECYCLE_SIGNATURE = { true: 'verified', false: rejectingTiers('#10').signature_invalid, null: rejectingTiers('#10').unsigned } as const satisfies Record<string, Tier>;

// LIFECYCLE_ATTESTATION_OTHER_RECORD and LIFECYCLE_REINSTATEMENT_UNMATCHED,
// trust-signal.ts: a carried node that names another record, and a reinstatement that
// does not name the latest withdrawal before it, or whose date or that withdrawal's
// cannot be read (spec §8.8.1, §8.10.1). Both are reported and neither moves the status.
const LIFECYCLE_OTHER_RECORD: Tier = 'attention';
const LIFECYCLE_REINSTATEMENT_UNMATCHED: Tier = 'attention';

// ATTESTATION_AUTHORIZATION_SIGNALS, trust-signal.ts (typedstandards#113 G0 D6 as
// corrected). A carried lifecycle node's signer reads `authorized`,
// `other_signer` (a third party's event) or `publisher_key_unbound`.
const ATTESTATION_AUTHORIZATION: Record<AttestationAuthorizationStatus, Tier> = {
  authorized: 'verified',
  not_checked: 'normal',
  other_signer: 'normal',
  publisher_key_unbound: 'attention',
  key_unbound: 'attention',
  binding_tier_off_ladder: 'attention',
  unsigned: 'attention',
  signature_invalid: 'alarm',
  node_id_mismatch: 'alarm',
};

// LIFECYCLE_ATTESTATION_MISSING_FIELD_SIGNALS, trust-signal.ts (typedstandards#113,
// the P5 ruling on F1 as the owner corrected it at the P5-fix gate): a carried
// lifecycle node that lacks a payload field §8.12.1 requires of its sub-type. It
// does not move the status; each field it lacks reads here, by name: attention on a
// node naming the record's signer, normal on a third party's (G0 D6 as corrected).
const LIFECYCLE_MISSING_FIELD = {
  names_publisher: 'attention',
  other_signer: 'normal',
} as const satisfies Record<string, Tier>;

// TYPE_RESOLUTION_SIGNALS.
const TYPE_RESOLUTION: Record<TypeResolutionStatus, Tier> = {
  ok: 'verified',
  implicit: 'normal',
  unknown_type: 'attention',
};

// SIGNER_IDENTITY_SIGNALS.
const SIGNER_IDENTITY: Record<SignerIdentityCheckStatus, Tier> = {
  ...rejectingTiers('#14'),
  ok: 'verified',
  no_signer: 'normal',
  no_registry_identity: 'normal',
  key_derived_match: 'normal',
};

// CAPTURE_METHOD_VOCAB_SIGNALS, trust-signal.ts: a value outside the profile's
// vocabulary rejects the record (spec §9.2 check #15).
const CAPTURE_METHOD_VOCAB: Record<CaptureMethodVocabStatus, Tier> = {
  ...rejectingTiers('#15'),
  ok: 'verified',
  producerProfile_bundle_unresolved: 'normal',
  no_capture_method: 'normal',
};

// CONTENT_PROFILE_SIGNALS.
const CONTENT_PROFILE: Record<ContentProfileStatus, Tier> = {
  ok: 'verified',
  contentProfile_absent: 'normal',
  contentProfile_unknown: 'attention',
  contentProfile_inconsistent: 'attention',
};

// SYSTEM_PROMPT_SIGNALS, trust-signal.ts (check #17, hub ADR-0038 §6): a datHere
// package that does not carry its system prompt's text reads attention, never alarm.
const SYSTEM_PROMPT: Record<SystemPromptStatus, Tier> = {
  ok: 'verified',
  skillText_absent: 'attention',
  not_applicable: 'normal',
};

/**
 * The tables under the site's own export names, for the test that compares them with
 * trust-signal.ts tier by tier.
 */
export const SITE_TABLES = {
  ENVELOPE_INTEGRITY_VERIFIED: ENVELOPE_INTEGRITY.verified,
  ENVELOPE_INTEGRITY_ALTERED: ENVELOPE_INTEGRITY.altered,
  ENVELOPE_INTEGRITY_CONTENT_PRIVATE: ENVELOPE_INTEGRITY['unavailable:private'],
  ENVELOPE_INTEGRITY_UNAVAILABLE: ENVELOPE_INTEGRITY['unavailable:unfetchable'],
  SIGNATURE_SIGNALS: SIGNATURE,
  CONTENT_CANONICALIZATION_SIGNALS: CONTENT_CANONICALIZATION,
  CONTENT_HASH_SIGNALS: CONTENT_HASH,
  KEY_TRUST_SIGNALS: KEY_TRUST,
  SIGNING_KEY_ID_SIGNALS: SIGNING_KEY_ID,
  TIMESTAMP_SIGNALS: TIMESTAMP,
  REKOR_SIGNALS: REKOR,
  BLOB_REF_REASON_SIGNALS: BLOB_REF_REASON,
  LIFECYCLE_ATTESTATION_NODE_ID_SIGNALS: LIFECYCLE_NODE_ID,
  LIFECYCLE_ATTESTATION_SIGNATURE_SIGNALS: LIFECYCLE_SIGNATURE,
  LIFECYCLE_ATTESTATION_OTHER_RECORD: LIFECYCLE_OTHER_RECORD,
  LIFECYCLE_REINSTATEMENT_UNMATCHED,
  ATTESTATION_AUTHORIZATION_SIGNALS: ATTESTATION_AUTHORIZATION,
  LIFECYCLE_ATTESTATION_MISSING_FIELD_SIGNALS: LIFECYCLE_MISSING_FIELD,
  TYPE_RESOLUTION_SIGNALS: TYPE_RESOLUTION,
  SIGNER_IDENTITY_SIGNALS: SIGNER_IDENTITY,
  CAPTURE_METHOD_VOCAB_SIGNALS: CAPTURE_METHOD_VOCAB,
  CONTENT_PROFILE_SIGNALS: CONTENT_PROFILE,
  SYSTEM_PROMPT_SIGNALS: SYSTEM_PROMPT,
} as const;

/** A carried lifecycle attestation, as `withdraw` prints it and `view` carries it. */
export interface CarriedNode {
  node: Record<string, unknown>;
  nodeId: string;
  signature?: { signature?: string; publicKey?: string; algorithm?: string } | null;
}

/** What a commitment view carried for check #8 that verify-core is not given offline. */
export interface CarriedProofs {
  /** The view names a transparency-log entry (a `rekorEntryId` that is not empty). */
  rekorEntryCarried?: boolean;
}

/** The record the carried nodes attest about: its signer identifier and signing key,
 *  as verify-core's `lifecycleTargetOf` gives them. */
export type ReadingTarget = LifecycleTarget;

/**
 * Every check's reading for one `verifyRecord` result and the lifecycle nodes the
 * record carries. With `target`, each carried lifecycle node that is intact and
 * validly signed also gets a signer reading from verify-core's per-node check.
 * Each carried node in the result's lifecycle chain that lacks a payload field
 * §8.12.1 requires of its sub-type gets one reading per field, named in the field
 * (`missingFields`, which `verifyLifecycleChain` records on the node's view):
 * attention when the node names the record's signer (`namesTarget`), normal on a
 * third party's. Check #7 reads the token verify-core checked, as the site's verdict
 * reads it (`classifyTimestamp`). Check #8 reads verify-core's one status for it
 * (`rekorCheck`), as the site does: the reason stands in for `failed` (alarm) and
 * `unconfirmed` (attention), and `not_carried` is a view that names a log entry
 * (`carriedProofs`) and carries no proof.
 */
export function readingsOf(
  result: VerifyResult,
  carried: readonly CarriedNode[],
  packageHash: string,
  target?: ReadingTarget,
  carriedProofs?: CarriedProofs,
): Reading[] {
  const out: Reading[] = [];
  const add = (check: string, field: string, status: string, tier: Tier) => out.push({ check, field, status, tier });

  const integrity = result.envelopeIntegrity;
  const integrityKey = integrity.status === 'unavailable' ? `unavailable:${integrity.reason ?? 'unfetchable'}` : integrity.status;
  add('#1', 'envelopeIntegrity', integrityKey, ENVELOPE_INTEGRITY[integrityKey as keyof typeof ENVELOPE_INTEGRITY]);
  add('#2', 'signatureValid', result.signatureFailReason ?? String(result.signatureValid), SIGNATURE[String(result.signatureValid) as keyof typeof SIGNATURE]);
  if (result.contentCanonicalization) {
    add('#3', 'contentCanonicalization', result.contentCanonicalization.status, CONTENT_CANONICALIZATION[result.contentCanonicalization.status]);
  }
  if (result.contentHash) add('#4', 'contentHash', result.contentHash.status, CONTENT_HASH[result.contentHash.status]);
  if (result.keyTrust) add('#5', 'keyTrust', result.keyTrust.status, KEY_TRUST[result.keyTrust.status]);
  if (result.signingKeyIdConsistency) {
    add('#6', 'signingKeyIdConsistency', result.signingKeyIdConsistency.status, SIGNING_KEY_ID[result.signingKeyIdConsistency.status]);
  }
  if (result.hasTimestamp) {
    const stamp = result.rfc3161;
    if (stamp?.verified) {
      add('#7', 'rfc3161', 'verified', TIMESTAMP.verified);
    } else {
      // A token present but not evaluated, or with a reason the table does not
      // name, reads as the site's verdict reads it: caveated, not failed.
      const reason = stamp?.reason;
      const tier = reason !== undefined && Object.hasOwn(TIMESTAMP_REASON_TIERS, reason) ? TIMESTAMP_REASON_TIERS[reason] : TIMESTAMP.unconfirmed;
      add('#7', 'rfc3161', reason ?? 'not_evaluated', tier);
    }
  }
  const log = result.rekorCheck;
  if (log.status !== 'absent') {
    add('#8', log.status === 'matched' ? 'rekorVerified' : 'rekorInclusion', log.reason ?? log.status, REKOR[log.status]);
  } else if (carriedProofs?.rekorEntryCarried) {
    add('#8', 'rekorInclusion', 'not_carried', REKOR.unconfirmed);
  }
  result.blobRefs.forEach((ref) => {
    const status = ref.ok ? 'ok' : (ref.reason ?? 'fetch_failed');
    add('#9', `blobRefs.${ref.field}`, status, ref.ok ? 'verified' : BLOB_REF_REASON[ref.reason ?? 'fetch_failed']);
  });
  carried.forEach((entry, i) => {
    const field = `lifecycleAttestations[${i}]`;
    if (entry.node['targetNodeId'] !== packageHash) {
      // verifyLifecycleChain leaves such a node out of this record's lifecycle.
      add('#10', `${field}.targetNodeId`, 'other_record', LIFECYCLE_OTHER_RECORD);
      return;
    }
    const verdict = verifyAttestationNode(entry.node, entry.nodeId, entry.signature ?? null);
    add('#10', `${field}.nodeId`, String(verdict.nodeIdMatches), LIFECYCLE_NODE_ID[String(verdict.nodeIdMatches) as 'true' | 'false']);
    add('#10', `${field}.signature`, verdict.signatureFailReason ?? String(verdict.signatureValid), LIFECYCLE_SIGNATURE[String(verdict.signatureValid) as keyof typeof SIGNATURE]);
    // The signer of a lifecycle node (publisher-only), read once the node is intact
    // and signed; the two readings above already speak for one that is not.
    const lifecycleNode = ATTESTATION_AUTHORIZATION_RULES[String(entry.node['type'])] === 'publisher-only';
    if (target && lifecycleNode && verdict.nodeIdMatches && verdict.signatureValid === true) {
      const check = checkAttestationNode(entry, { target });
      add('#10', `${field}.signer`, check.status, ATTESTATION_AUTHORIZATION[check.status]);
    }
    if (result.lifecycle?.unmatchedReinstatements?.includes(entry.nodeId)) {
      add('#10', `${field}.priorWithdrawalNodeId`, 'reinstatement_unmatched', LIFECYCLE_REINSTATEMENT_UNMATCHED);
    }
    // A node in the chain that lacks a required payload field does not move the
    // status (§8.12.3); each field it lacks reads by name, at attention when the node
    // names the record's signer and at normal on a third party's.
    const view = (result.lifecycle?.chain ?? []).find((v) => v.nodeId === entry.nodeId);
    const missingTier = LIFECYCLE_MISSING_FIELD[view?.namesTarget === true ? 'names_publisher' : 'other_signer'];
    for (const missing of view?.missingFields ?? []) {
      add('#10', `${field}.${missing}`, 'missing_required_field', missingTier);
    }
  });
  if (result.typeResolution) add('#12', 'typeResolution', result.typeResolution.status, TYPE_RESOLUTION[result.typeResolution.status]);
  if (result.signerIdentity) add('#14', 'signerIdentity', result.signerIdentity.status, SIGNER_IDENTITY[result.signerIdentity.status]);
  if (result.captureMethodVocab) {
    add('#15', 'captureMethodVocab', result.captureMethodVocab.status, CAPTURE_METHOD_VOCAB[result.captureMethodVocab.status]);
  }
  if (result.contentProfile) add('#16', 'contentProfile', result.contentProfile.status, CONTENT_PROFILE[result.contentProfile.status]);
  if (result.systemPrompt) add('#17', 'systemPrompt', result.systemPrompt.status, SYSTEM_PROMPT[result.systemPrompt.status]);
  return out;
}

/**
 * The readings of one attestation checked with no target record (typedstandards#120),
 * from verify-core's per-node check: integrity and signature, then, on a node that is
 * intact and signed, its signer and each required §8.12.1 field it lacks. A
 * publisher-only node reads `not_checked`, since that rule compares it with the target;
 * but a did:key binds by derivation alone, so one the signing key does not derive
 * reads `key_unbound` for every type.
 */
export function attestationReadings(check: AttestationCheck, signerIdentifier: string): Reading[] {
  const out: Reading[] = [];
  const add = (field: string, status: string, tier: Tier) => out.push({ check: '#10', field: `attestation.${field}`, status, tier });
  add('nodeId', String(check.nodeIdMatches), LIFECYCLE_NODE_ID[String(check.nodeIdMatches) as 'true' | 'false']);
  add('signature', check.signatureFailReason ?? String(check.signatureValid), LIFECYCLE_SIGNATURE[String(check.signatureValid) as keyof typeof SIGNATURE]);
  if (!check.nodeIdMatches || check.signatureValid !== true) return out;
  const status = check.status === 'not_checked' && isKeyDerivedIdentifier(signerIdentifier) && !check.keyBound ? 'key_unbound' : check.status;
  add('signer', status, ATTESTATION_AUTHORIZATION[status]);
  for (const missing of check.missingFields) add(missing, 'missing_required_field', LIFECYCLE_MISSING_FIELD.names_publisher);
  return out;
}
