// The self-certifying signer's key-trust rule (hub ADR-0030 §3, §4) —
// browser-safe. Internal to verify-core: `evaluateKeyTrust` applies it; the
// package entry point does not re-export it.

import type { SignerIdentity } from './types.ts';
import type { KeyTrustResult, TrustRegistryProvenance } from './trust-registry.ts';
import { deriveKeyDerivedIdentifier, isKeyDerivedIdentifier } from './did-key.ts';

/** The one `bindingTier` under which a derived match is `self_certified`. */
export const SELF_CERTIFYING_TIER = 'pseudonymous';

/** Verdicts that say the key must not be trusted for this signature. A
 *  bundle-carried registry may report these about a key-derived signer. */
const LOWERING_STATUSES: ReadonlySet<string> = new Set(['revoked', 'deprecated_invalid', 'unknown_status']);

/** The outcome of comparing a key-derived `signer.identifier` with the
 *  identifier derived from the envelope's `publicKey` (ADR-0030 §2). */
export interface KeyDerivedComparison {
  claimed: string;
  /** Absent when the derivation failed (a malformed key). */
  derived?: string;
  match: boolean;
}

/**
 * Compare the package's `signer.identifier` with the identifier derived from
 * the envelope's `publicKey`. Returns `null` when the self-certifying check
 * does not run: no signer, an identifier that is not key-derived, or no
 * envelope key. A failed derivation is a mismatch with no `derived` value.
 */
export function compareKeyDerivedIdentifier(
  signer: unknown,
  publicKey: string | undefined,
): KeyDerivedComparison | null {
  if (!signer || typeof signer !== 'object') return null;
  const claimed = (signer as SignerIdentity).identifier;
  if (!isKeyDerivedIdentifier(claimed) || !publicKey) return null;
  let derived: string;
  try {
    derived = deriveKeyDerivedIdentifier(publicKey);
  } catch {
    return { claimed, match: false };
  }
  return { claimed, derived, match: derived === claimed };
}

/** Verdicts that confirm the key. */
const RAISING_STATUSES: ReadonlySet<string> = new Set(['active', 'deprecated_valid']);

/**
 * ADR-0030 §4 rules 2-3, as amended at gate G2 (spec v0.1.9 §9.4): which verdicts of
 * the key document count for a signer with a key-derived identifier, at any
 * `bindingTier`, whether or not the identifier matched its envelope key.
 *   - A document fetched from the declared `trustRegistryUrl` that lists the key
 *     decides: its verdict stands.
 *   - Any other document (bundle-carried, or with no stated provenance) contributes
 *     only a lowering verdict (`revoked`, `deprecated_invalid`, `unknown_status`). A
 *     raising one (`active`, `deprecated_valid`) is ignored.
 *   - With no document listing the key, or a raising verdict ignored, the answer is
 *     `envelopeAlone`: what the envelope gives with no document supplied
 *     (`evaluateKeyTrust` says what that is), never `verified: true`. `unknown_key` says
 *     that the signer should have been listed, which holds for no key-derived identifier.
 */
export function keyDerivedKeyTrust(
  verdict: KeyTrustResult,
  provenance: TrustRegistryProvenance | undefined,
  envelopeAlone: KeyTrustResult,
): KeyTrustResult {
  if (LOWERING_STATUSES.has(verdict.status)) return verdict;
  return provenance === 'declared-url' && RAISING_STATUSES.has(verdict.status) ? verdict : envelopeAlone;
}
