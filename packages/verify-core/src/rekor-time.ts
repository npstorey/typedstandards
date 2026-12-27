// The time a transparency log gives an entry, and the log's signature over it
// (spec §8.3.3) — browser-safe, offline.
//
// An inclusion proof and a checkpoint carry no time. Rekor states when it accepted an
// entry (`integratedTime`) and signs that time together with the entry (the signed entry
// timestamp). The signed bytes are the RFC 8785 form of an object with the entry's
// `body`, `integratedTime`, `logID` and `logIndex`, under ECDSA P-256 with SHA-256
// and the log's own key: the key that signs its checkpoints.
//
// `logIndex` here is the entry's position in the whole log. It is not the `logIndex`
// of an inclusion proof, which is the leaf's place in one tree.

import { p256 } from '@noble/curves/nist.js';
import { jcs } from './canonicalization.ts';
import { base64ToBytes, utf8ToBytes } from './primitives.ts';
import { entryRecordsPackage } from './rekor-binding.ts';
import { REKOR_LOG_ANCHORS, type RekorLogAnchor } from './rekor-inclusion.ts';
import type { Rfc3161VerifyResult } from './rfc3161.ts';

/** The three fields of a view, as it carries them (spec §8.8.1). */
export interface CarriedRekorTime {
  /** When the log accepted the entry, in whole seconds since 1970-01-01T00:00:00Z. */
  rekorIntegratedTime?: number | null;
  /** The log's signature over that time and the entry, base64. */
  rekorSignedEntryTimestamp?: string | null;
  /** The entry's position in the whole log: an integer, zero or more. Not the
   *  `logIndex` inside `rekorInclusionProof`, the leaf's place in one tree. */
  rekorLogIndex?: number | null;
}

/** Why a log time that was given is not a proved time. */
export type RekorTimeReason =
  /** One or two of the three fields are missing, null or empty. */
  | 'field_missing'
  /** A field is not of its stated type. */
  | 'field_malformed'
  /** Check #8 is neither `included` nor `matched`, or the entry is not this package's. */
  | 'entry_not_confirmed'
  /** The signature verifies under no pinned log key over these values. */
  | 'signature_invalid';

/** Whether the log's time is a proved time. It rejects nothing by itself. */
export interface RekorTimeCheck {
  /** `absent`: no log time was given. */
  status: 'absent' | 'proved' | 'not_proved';
  reason?: RekorTimeReason;
  /** The fields that `reason` is about, by their names in a view. */
  fields?: Array<keyof CarriedRekorTime>;
  /** The proved time, in seconds. Present only with `proved`. */
  integratedTime?: number;
}

const isAbsent = (value: unknown): boolean => value === undefined || value === null || value === '';
const isCount = (value: unknown): value is number => Number.isSafeInteger(value) && (value as number) >= 0;

function signedBy(anchor: RekorLogAnchor, body: string, integratedTime: number, logIndex: number, signature: string): boolean {
  try {
    const signed = utf8ToBytes(jcs({ body, integratedTime, logID: anchor.logId, logIndex }));
    return p256.verify(base64ToBytes(signature), signed, rawPointOf(anchor), { format: 'der', lowS: false });
  } catch {
    return false;
  }
}

/** A P-256 SPKI ends in the 65-byte uncompressed point. */
const rawPointOf = (anchor: RekorLogAnchor): Uint8Array => base64ToBytes(anchor.publicKeyDer).slice(-65);

/**
 * Read the log's time for the entry `entryBody`. `logId` is the log's id when the source
 * states one (the log's API does, a view does not); it must then be a pinned log's.
 * `verifyRecord` also asks that check #8 is `included` or `matched`.
 */
export function readRekorTime(
  entryBody: string | null | undefined,
  given: CarriedRekorTime,
  packageHash: string,
  logId?: unknown,
): RekorTimeCheck {
  const { rekorIntegratedTime: time, rekorSignedEntryTimestamp: signature, rekorLogIndex: index } = given;
  const wellFormed: Array<[keyof CarriedRekorTime, unknown, boolean]> = [
    ['rekorIntegratedTime', time, isCount(time)],
    ['rekorSignedEntryTimestamp', signature, typeof signature === 'string'],
    ['rekorLogIndex', index, isCount(index)],
  ];
  const missing = wellFormed.filter(([, value]) => isAbsent(value)).map(([name]) => name);
  if (missing.length === wellFormed.length) return { status: 'absent' };
  if (missing.length > 0) return { status: 'not_proved', reason: 'field_missing', fields: missing };
  const malformed = wellFormed.filter(([, , ok]) => !ok).map(([name]) => name);
  if (malformed.length > 0) return { status: 'not_proved', reason: 'field_malformed', fields: malformed };

  if (!entryBody || !entryRecordsPackage(entryBody, packageHash)) return { status: 'not_proved', reason: 'entry_not_confirmed' };
  const anchors = REKOR_LOG_ANCHORS.filter((anchor) => logId === undefined || anchor.logId === logId);
  return anchors.some((anchor) => signedBy(anchor, entryBody, time as number, index as number, signature as string))
    ? { status: 'proved', integratedTime: time as number }
    : { status: 'not_proved', reason: 'signature_invalid' };
}

/** The one reading of the log time a record carries and the one the log answered with.
 *  `entryConfirmed`: check #8 is `included` or `matched`. The earlier proved time counts. */
export function rekorTimeOf(entryConfirmed: boolean, readings: readonly RekorTimeCheck[]): RekorTimeCheck {
  const given = readings.filter((r) => r.status !== 'absent');
  const first = given[0];
  if (!first) return { status: 'absent' };
  if (!entryConfirmed) return first.status === 'proved' ? { status: 'not_proved', reason: 'entry_not_confirmed' } : first;
  const proved = given.filter((r) => r.status === 'proved').sort((a, b) => a.integratedTime! - b.integratedTime!)[0];
  return proved ?? first;
}

/**
 * The proved time of a record (spec §8.3.3), in milliseconds since epoch: the earlier of
 * a verified RFC 3161 token's `genTime` and the log's proved time. Undefined when there
 * is neither. A time the signer wrote is never one.
 */
export function provedTimeOf(result: {
  rekorTime: RekorTimeCheck;
  rfc3161: Pick<Rfc3161VerifyResult, 'verified' | 'genTime'> | null;
}): number | undefined {
  const times = [
    result.rfc3161?.verified ? result.rfc3161.genTime : undefined,
    result.rekorTime.status === 'proved' && result.rekorTime.integratedTime !== undefined ? result.rekorTime.integratedTime * 1000 : undefined,
  ].filter((time) => time !== undefined);
  return times.length > 0 ? Math.min(...times) : undefined;
}
