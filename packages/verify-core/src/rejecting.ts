// Which results reject a node (specification §9.1.1), as data, and the one function
// that reads a `verifyRecord` result against it. A node is rejected when at least one
// check ends in a status marked `rejects` here, and is not rejected otherwise.
//
// Each row is held to the union its check returns, so a status added to a check fails
// this file's typecheck until it has an answer; rejecting.test.ts holds the table to
// the specification's.

import type { BlobRefVerifyReason } from './blob-ref.ts';
import type {
  CaptureMethodVocabStatus,
  ContentCanonicalizationStatus,
  ContentHashStatus,
  ContentProfileStatus,
  SignerIdentityCheckStatus,
  SigningKeyIdConsistencyStatus,
  SystemPromptStatus,
  TypeResolutionStatus,
} from './checks.ts';
import type { FailedLifecycleAttestation, LifecycleStatus } from './lifecycle.ts';
import type { RekorCheckStatus } from './rekor-binding.ts';
import type { Rfc3161FailReason } from './rfc3161.ts';
import type { SignatureFailReason } from './signature.ts';
import type { KeyTrustStatus } from './trust-registry.ts';
import type { EnvelopeIntegrityResult, VerifyResult } from './verify.ts';

/** What a status does to the node: `rejects` it, or is `reported` with the answer. */
export type ResultAnswer = 'rejects' | 'reported';

/** Check #7's status (specification §9.2 check #7). `failed` rejects the node. */
export type TimestampCheckStatus = 'absent' | 'verified' | 'failed' | 'unconfirmed';

/** Which status each reason a token does not verify gives check #7 (§9.2). */
export const RFC3161_REASON_STATUS: Readonly<Record<Rfc3161FailReason, 'failed' | 'unconfirmed'>> = {
  parse_error: 'failed',
  imprint_mismatch: 'failed',
  no_message_digest: 'failed',
  content_not_bound: 'failed',
  no_signing_cert: 'failed',
  eku_not_timestamping: 'failed',
  genTime_outside_validity: 'failed',
  signature_invalid: 'failed',
  chain_signature_invalid: 'failed',
  unexpected_algorithm: 'unconfirmed',
  untrusted_root: 'unconfirmed',
  chain_incomplete: 'unconfirmed',
  chain_algorithm_unsupported: 'unconfirmed',
  chain_outside_validity: 'unconfirmed',
};

/**
 * The table of specification §9.1.1: every check, its statuses, and the answer each
 * gives. The specification states some results in words; the names given to those here
 * are this package's:
 *   - `before #1`: `not_utf8`, `not_json`, `repeated_member_name`, `unpaired_surrogate`
 *     (in the package), `unpaired_surrogate_outside_package` and `noncharacter`. They
 *     are found when the file is read, before `verifyRecord` runs, so a `VerifyResult`
 *     holds none of them and `rejectingChecks` cannot list them: a caller that reads
 *     the file applies them itself.
 *   - `#2`: `no_signature` (none is supplied) and `verified`.
 *   - `#9`: `ok` (the bytes match).
 *   - `#10`: `node_id_mismatch`, `signature_invalid` and `unsigned`, for a carried
 *     attestation that names the node; `set_aside` and `not_signer_matched`.
 *   - `#11`: `stated`. `#13`: `recomputed`.
 */
export const REJECTING_RESULTS = {
  'before #1': {
    not_utf8: 'rejects',
    not_json: 'rejects',
    repeated_member_name: 'rejects',
    unpaired_surrogate: 'rejects',
    unpaired_surrogate_outside_package: 'reported',
    noncharacter: 'reported',
  },
  '#1': { altered: 'rejects', verified: 'reported', unavailable: 'reported' },
  '#2': {
    no_signature: 'rejects',
    unsupported_algorithm: 'rejects',
    signature_malformed: 'rejects',
    public_key_malformed: 'rejects',
    signature_mismatch: 'rejects',
    verified: 'reported',
  },
  '#3': { ok: 'reported', implicit: 'reported', unknown_canonicalization_rule: 'reported' },
  '#4': {
    content_hash_mismatch: 'rejects',
    ok: 'reported',
    legacy_relabeled: 'reported',
    contentHash_no_supported_algorithm: 'reported',
    unresolved_rule: 'reported',
    content_bytes_unavailable: 'reported',
  },
  '#5': {
    revoked: 'rejects',
    deprecated_invalid: 'rejects',
    unknown_status: 'rejects',
    unknown_key: 'rejects',
    active: 'reported',
    deprecated_valid: 'reported',
    registry_unavailable: 'reported',
    legacy_embedded: 'reported',
    self_certified: 'reported',
  },
  '#6': { signingKeyId_mismatch: 'rejects', ok: 'reported', kid_absent: 'reported', signingKeyId_absent: 'reported' },
  '#7': { failed: 'rejects', verified: 'reported', unconfirmed: 'reported', absent: 'reported' },
  '#8': { failed: 'rejects', included: 'reported', matched: 'reported', unconfirmed: 'reported', absent: 'reported' },
  '#9': { invalid_ref: 'rejects', size_mismatch: 'rejects', hash_mismatch: 'rejects', ok: 'reported', fetch_failed: 'reported' },
  '#10': {
    node_id_mismatch: 'rejects',
    signature_invalid: 'rejects',
    unsigned: 'rejects',
    active: 'reported',
    withdrawn: 'reported',
    superseded: 'reported',
    reinstatement_unmatched: 'reported',
    set_aside: 'reported',
    not_signer_matched: 'reported',
  },
  '#11': { stated: 'reported' },
  '#12': { ok: 'reported', implicit: 'reported', unknown_type: 'reported' },
  '#13': { recomputed: 'reported', unknown_target_node: 'reported' },
  '#14': {
    signer_identity_mismatch: 'rejects',
    key_derived_mismatch: 'rejects',
    ok: 'reported',
    key_derived_match: 'reported',
    no_signer: 'reported',
    no_registry_identity: 'reported',
  },
  '#15': { captureMethod_unknown: 'rejects', ok: 'reported', no_capture_method: 'reported', producerProfile_bundle_unresolved: 'reported' },
  '#16': { ok: 'reported', contentProfile_absent: 'reported', contentProfile_unknown: 'reported', contentProfile_inconsistent: 'reported' },
  '#17': { ok: 'reported', skillText_absent: 'reported', not_applicable: 'reported' },
} as const satisfies {
  readonly 'before #1': Readonly<Record<string, ResultAnswer>>;
  readonly '#1': Readonly<Record<EnvelopeIntegrityResult['status'], ResultAnswer>>;
  readonly '#2': Readonly<Record<SignatureFailReason | 'no_signature' | 'verified', ResultAnswer>>;
  readonly '#3': Readonly<Record<ContentCanonicalizationStatus, ResultAnswer>>;
  readonly '#4': Readonly<Record<ContentHashStatus, ResultAnswer>>;
  readonly '#5': Readonly<Record<KeyTrustStatus, ResultAnswer>>;
  readonly '#6': Readonly<Record<SigningKeyIdConsistencyStatus, ResultAnswer>>;
  readonly '#7': Readonly<Record<TimestampCheckStatus, ResultAnswer>>;
  readonly '#8': Readonly<Record<RekorCheckStatus, ResultAnswer>>;
  readonly '#9': Readonly<Record<BlobRefVerifyReason | 'ok', ResultAnswer>>;
  readonly '#10': Readonly<
    Record<
      LifecycleStatus | 'node_id_mismatch' | 'signature_invalid' | 'unsigned' | 'reinstatement_unmatched' | 'set_aside' | 'not_signer_matched',
      ResultAnswer
    >
  >;
  readonly '#11': Readonly<Record<'stated', ResultAnswer>>;
  readonly '#12': Readonly<Record<TypeResolutionStatus, ResultAnswer>>;
  readonly '#13': Readonly<Record<'recomputed' | 'unknown_target_node', ResultAnswer>>;
  readonly '#14': Readonly<Record<SignerIdentityCheckStatus, ResultAnswer>>;
  readonly '#15': Readonly<Record<CaptureMethodVocabStatus, ResultAnswer>>;
  readonly '#16': Readonly<Record<ContentProfileStatus, ResultAnswer>>;
  readonly '#17': Readonly<Record<SystemPromptStatus, ResultAnswer>>;
};

/** A row of the table: `before #1`, or a check's number. */
export type RejectingResultsRow = keyof typeof REJECTING_RESULTS;

/** One check that rejects the node. */
export interface RejectingCheck {
  /** The check's number, `#1` to `#17`. */
  check: Exclude<RejectingResultsRow, 'before #1'>;
  /** Where the status is in the result: a field of `VerifyResult`, or a place in one
   *  (`blobRefs.<field>`, `lifecycle.failedAttestations[<index>]`). */
  field: string;
  /** The status, as `REJECTING_RESULTS` names it. */
  status: string;
}

/** Check #7's status. A token that was not evaluated, or that did not verify for no
 *  reason `RFC3161_REASON_STATUS` holds, was not checked to an end: `unconfirmed`. */
function timestampStatus(result: VerifyResult): TimestampCheckStatus {
  if (!result.hasTimestamp) return 'absent';
  if (result.rfc3161?.verified) return 'verified';
  const reason = result.rfc3161?.reason;
  return reason !== undefined && Object.hasOwn(RFC3161_REASON_STATUS, reason) ? RFC3161_REASON_STATUS[reason] : 'unconfirmed';
}

function signatureStatus(result: VerifyResult): SignatureFailReason | 'no_signature' | 'verified' {
  if (result.signatureValid === null) return 'no_signature';
  return result.signatureValid ? 'verified' : (result.signatureFailReason ?? 'signature_mismatch');
}

/** Each way a carried attestation that names the node does not hold. */
function attestationStatuses(entry: FailedLifecycleAttestation): string[] {
  const statuses: string[] = [];
  if (!entry.nodeIdMatches) statuses.push('node_id_mismatch');
  if (entry.signatureValid === false) statuses.push('signature_invalid');
  if (entry.signatureValid === null) statuses.push('unsigned');
  return statuses;
}

/**
 * The checks of a `verifyRecord` result that reject the node, in the order of their
 * numbers (specification §9.1.1); empty when none does. Check #9 gives one entry for
 * each file reference that fails, and check #10 one for each way a carried attestation
 * does not hold.
 *
 * An empty list is not a finding that the record is true, or that every check ran: a
 * check that could not run reports so in the result and rejects nothing. The results
 * found while the file is read (the table's `before #1`) are not in a `VerifyResult`.
 */
export function rejectingChecks(result: VerifyResult): RejectingCheck[] {
  const out: RejectingCheck[] = [];
  const read = (check: RejectingCheck['check'], field: string, status: string | undefined): void => {
    const row: Readonly<Record<string, ResultAnswer>> = REJECTING_RESULTS[check];
    if (status !== undefined && Object.hasOwn(row, status) && row[status] === 'rejects') out.push({ check, field, status });
  };
  read('#1', 'envelopeIntegrity', result.envelopeIntegrity.status);
  read('#2', 'signatureValid', signatureStatus(result));
  read('#3', 'contentCanonicalization', result.contentCanonicalization?.status);
  read('#4', 'contentHash', result.contentHash?.status);
  read('#5', 'keyTrust', result.keyTrust?.status);
  read('#6', 'signingKeyIdConsistency', result.signingKeyIdConsistency?.status);
  read('#7', 'rfc3161', timestampStatus(result));
  read('#8', 'rekorCheck', result.rekorCheck.status);
  for (const ref of result.blobRefs) read('#9', `blobRefs.${ref.field}`, ref.ok ? 'ok' : ref.reason);
  (result.lifecycle.failedAttestations ?? []).forEach((entry, i) => {
    for (const status of attestationStatuses(entry)) read('#10', `lifecycle.failedAttestations[${i}]`, status);
  });
  read('#12', 'typeResolution', result.typeResolution?.status);
  read('#14', 'signerIdentity', result.signerIdentity?.status);
  read('#15', 'captureMethodVocab', result.captureMethodVocab?.status);
  read('#16', 'contentProfile', result.contentProfile?.status);
  read('#17', 'systemPrompt', result.systemPrompt?.status);
  return out;
}
