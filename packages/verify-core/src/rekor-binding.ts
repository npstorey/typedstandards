// Check 8's inclusion verdict, bound to the record (spec §9.2 check #8) —
// browser-safe, offline.
//
// `verifyRekorInclusion` says whether a log entry is in a log the pinned key
// vouches for. A verdict about a record also needs the entry to be that record's:
// its body's `spec.data.hash` is `sha512` with the value
// `rekorHashForPackage(packageHash)`, the comparison `verifyRekorEntry` makes for
// hash parity. Both sources of a verdict read it here: the entry body and proof an
// input carries (`verifyRecord`) and an entry `verifyRekorEntry` fetches.
//
// It also puts the parts of check #8 into its one status (`rekorCheckOf`).
//
// Internal: `index.ts` re-exports only this module's types and `REKOR_REASON_STATUS`.

import { base64ToBytes } from './primitives.ts';
import { rekorHashForPackage } from './signature.ts';
import {
  readInclusionProof,
  verifyRekorInclusion,
  type CarriedInclusionProof,
  type RekorInclusionFailReason,
  type RekorInclusionProof,
  type RekorInclusionResult,
} from './rekor-inclusion.ts';

/** Whether a log entry body is the entry of `packageHash`: a `hashedrekord` entry,
 *  version `0.0.1`, whose `spec.data.hash` is `sha512` with the value
 *  `rekorHashForPackage(packageHash)`. An empty hash, or a body that does not
 *  decode, records nothing. */
export function entryRecordsPackage(entryBody: string | Uint8Array, packageHash: string): boolean {
  if (!packageHash) return false;
  try {
    const bytes = typeof entryBody === 'string' ? base64ToBytes(entryBody) : entryBody;
    const body = JSON.parse(new TextDecoder().decode(bytes)) as {
      kind?: unknown;
      apiVersion?: unknown;
      spec?: { data?: { hash?: { algorithm?: unknown; value?: unknown } } };
    } | null;
    if (body?.kind !== 'hashedrekord' || body.apiVersion !== '0.0.1') return false;
    const hash = body.spec?.data?.hash;
    return hash?.algorithm === 'sha512' && hash.value === rekorHashForPackage(packageHash);
  } catch {
    return false;
  }
}

/**
 * Check 8's inclusion verdict for a record. An entry that does not record
 * `packageHash` reads `inclusionVerified: false` and `checkpointVerified: false`,
 * with the proof's `treeSize` and `leafIndex` and the reason
 * `entry_not_this_record` (the proof is not evaluated). Otherwise the verdict is `verifyRekorInclusion`'s.
 */
export function verifyRekorInclusionForRecord(
  entryBody: string | Uint8Array,
  inclusionProof: RekorInclusionProof,
  packageHash: string,
): RekorInclusionResult {
  if (!entryRecordsPackage(entryBody, packageHash)) {
    return {
      inclusionVerified: false,
      checkpointVerified: false,
      treeSize: inclusionProof.treeSize,
      leafIndex: inclusionProof.logIndex,
      reason: 'entry_not_this_record',
    };
  }
  return verifyRekorInclusion(entryBody, inclusionProof);
}

/** The inclusion verdict of an entry body and a proof as they were supplied, or
 *  null when one of them is absent or incomplete: nothing was then checked. */
export function readRekorInclusion(
  entryBody: string | null | undefined,
  inclusionProof: CarriedInclusionProof | null | undefined,
  packageHash: string,
): RekorInclusionResult | null {
  if (!entryBody) return null;
  const reading = readInclusionProof(inclusionProof);
  if (reading.state === 'malformed') {
    return { inclusionVerified: false, checkpointVerified: false, reason: 'proof_malformed' };
  }
  return reading.state === 'complete' ? verifyRekorInclusionForRecord(entryBody, reading.proof, packageHash) : null;
}

/** Check #8's status (specification §9.2 check #8). `failed` rejects the node. */
export type RekorCheckStatus = 'absent' | 'included' | 'matched' | 'failed' | 'unconfirmed';

/** Why check #8 reads `failed` or `unconfirmed`. */
export type RekorCheckReason =
  | RekorInclusionFailReason
  /** A log field, or a member of the inclusion proof, is missing or empty. */
  | 'proof_incomplete'
  /** The entry could not be read from the log. */
  | 'log_unavailable';

/** Which status each reason gives. */
export const REKOR_REASON_STATUS: Readonly<Record<RekorCheckReason, 'failed' | 'unconfirmed'>> = {
  entry_not_this_record: 'failed',
  proof_malformed: 'failed',
  leaf_index_out_of_range: 'failed',
  proof_wrong_length: 'failed',
  root_mismatch: 'failed',
  checkpoint_unparseable: 'failed',
  checkpoint_root_mismatch: 'failed',
  checkpoint_signature_invalid: 'failed',
  checkpoint_unknown_anchor: 'unconfirmed',
  proof_incomplete: 'unconfirmed',
  log_unavailable: 'unconfirmed',
};

/** Check #8's result: its status and, for `failed` and `unconfirmed`, the reason. */
export interface RekorCheck {
  status: RekorCheckStatus;
  reason?: RekorCheckReason;
}

/**
 * Check #8's status from what was supplied (`supplied`: any of the three log fields),
 * the verdict of the carried proof and what the log answered, each null when it was
 * not checked or not asked. A failure in either decides first, then a proof that
 * holds, then a proof whose checkpoint names no pinned key; an entry the log returned
 * for this package, with no proof checked, is `matched`.
 */
export function rekorCheckOf(
  supplied: boolean,
  carried: RekorInclusionResult | null,
  fetched: { verified: boolean; reason?: RekorCheckReason; inclusion?: RekorInclusionResult } | null,
): RekorCheck {
  if (!supplied) return { status: 'absent' };
  const inclusions = [carried, fetched?.inclusion].filter((r) => r !== null && r !== undefined);
  const reasons = [carried?.reason, fetched?.reason, fetched?.inclusion?.reason].filter((r) => r !== undefined);
  const failed = reasons.find((r) => REKOR_REASON_STATUS[r] === 'failed');
  if (failed) return { status: 'failed', reason: failed };
  if (inclusions.some((r) => r.inclusionVerified && r.checkpointVerified)) return { status: 'included' };
  if (reasons.length === 0 && fetched?.verified) return { status: 'matched' };
  return { status: 'unconfirmed', reason: reasons[0] ?? 'proof_incomplete' };
}
