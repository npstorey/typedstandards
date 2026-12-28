// Rekor transparency-log check (spec §9.2 check #8) — browser-safe.
//
// Factored from the server `verify.ts`. This module does hash-PARITY: re-fetch the
// entry and compare the stored SHA-512 hash. When the fetched entry carries an
// inclusion proof it ALSO runs cryptographic Merkle-inclusion verification against
// the pinned log key (`rekor-inclusion.ts`, civic-ai-tools-website#119 P1) — the
// same offline check a carried bundle runs. Node swaps: the SHA-512 prehash uses `@noble/hashes`
// (via `rekorHashForPackage`, in `rekor-binding.ts`), the base64 body decode uses
// `atob` + `TextDecoder` instead of `Buffer`, and the network fetch is injected.

import { type RekorInclusionProof, type RekorInclusionResult } from './rekor-inclusion.ts';
import { entryRecordsPackage, readRekorInclusion } from './rekor-binding.ts';
import { readRekorTime, type RekorTimeCheck } from './rekor-time.ts';
import type { FetchLike } from './types.ts';

export interface RekorVerifyResult {
  /** Hash-parity: the entry's recorded SHA-512 prehash matches the package. */
  verified: boolean;
  /** Why `verified` is false: the entry the log returned is not this package's, or
   *  no entry could be read from the log. */
  reason?: 'entry_not_this_record' | 'log_unavailable';
  logIndex?: number;
  /** The time the log's reply states, unchecked. Only `time` says whether it is proved. */
  integratedTime?: number;
  /** Whether the log's own signature proves that time (spec §8.3.3). */
  time?: RekorTimeCheck;
  logEntryUrl?: string;
  /** Cryptographic Merkle-inclusion verdict (#119), when the fetched entry carries
   *  an inclusion proof; not verified when the entry does not record this package's
   *  hash. Additive — `verified` (hash-parity) is unchanged. */
  inclusion?: RekorInclusionResult;
}

/**
 * Verify that a Rekor transparency log entry is consistent with a published
 * package.
 *
 * The `packageHash` argument is the SHA-256 hash our system stores as
 * `basePackageHash`. Rekor's entry does NOT store that value directly — it stores
 * the SHA-512 prehash of the signed message (see `rekorHashForPackage`), because
 * the submission uses Ed25519ph. We derive the expected Rekor hash here and
 * compare.
 *
 * The fetcher is injected (defaults to `globalThis.fetch`); the GET carries no
 * custom headers so it is CORS-preflight-free.
 */
export async function verifyRekorEntry(
  entryId: string,
  packageHash: string,
  options: { fetch?: FetchLike; signal?: AbortSignal } = {},
): Promise<RekorVerifyResult> {
  const fetcher = options.fetch ?? (globalThis.fetch as unknown as FetchLike);
  try {
    const response = await fetcher(
      `https://rekor.sigstore.dev/api/v1/log/entries/${entryId}`,
      { signal: options.signal ?? AbortSignal.timeout(10_000) },
    );

    if (!response.ok) {
      return { verified: false, reason: 'log_unavailable' };
    }

    const result = (await response.json()) as Record<string, RekorLogEntry>;
    const entry = (Object.hasOwn(result, entryId) ? result[entryId] : undefined) || Object.values(result)[0];
    if (!entry || typeof entry.body !== 'string' || entry.body === '') {
      return { verified: false, reason: 'log_unavailable' };
    }

    // The entry's kind, version, hash algorithm and hash value (`rekor-binding.ts`).
    const verified = entryRecordsPackage(entry.body, packageHash);

    // Deepen #8 (civic-ai-tools-website#119): when the entry carries an inclusion
    // proof, cryptographically verify Merkle inclusion against the pinned log key —
    // the same offline check a carried bundle runs, here over the fetched entry, and
    // bound to this record: an entry that does not record `packageHash` is not
    // verified (`rekor-binding.ts`).
    const inclusion = readRekorInclusion(entry.body, entry.verification?.inclusionProof, packageHash);

    return {
      verified,
      ...(verified ? {} : { reason: 'entry_not_this_record' as const }),
      logIndex: entry.logIndex,
      integratedTime: entry.integratedTime,
      time: readRekorTime(
        entry.body,
        {
          rekorIntegratedTime: entry.integratedTime ?? null,
          rekorSignedEntryTimestamp: entry.verification?.signedEntryTimestamp ?? null,
          rekorLogIndex: entry.logIndex ?? null,
        },
        packageHash,
        entry.logID ?? null,
      ),
      logEntryUrl: `https://search.sigstore.dev/?logIndex=${entry.logIndex}`,
      ...(inclusion ? { inclusion } : {}),
    };
  } catch (err) {
    console.error('[verify] Rekor verification error:', err);
    return { verified: false, reason: 'log_unavailable' };
  }
}

interface RekorLogEntry {
  body: string;
  logIndex?: number;
  integratedTime?: number;
  logID?: string;
  verification?: { inclusionProof?: RekorInclusionProof; signedEntryTimestamp?: string };
}
