// Trust registry types + key-trust evaluation (spec §8.3.3, §9.2 check #5) —
// browser-safe.
//
// Each publisher publishes its own authorized signing keys at a
// `/.well-known/*` registry, named by the package's declared
// `trustRegistryUrl`. Verification treats the resolved registry as the source
// of truth for which `(kid, publicKey)` pairs are allowed and their rotation
// state: keys absent or revoked fail verification regardless of cryptographic
// correctness — a locally valid signature from an unrecognised key is still
// not "trusted evidence".
//
// These functions are pure: the registry is passed IN as already-parsed data.
// Loading it — however a caller chooses to (a build-time embed, a filesystem
// read, a network fetch, or some mix) — is entirely the caller's job; this
// module has no opinion on how a registry was obtained, only on what it means
// once handed to `verifyKeyTrust`.

import { samePublicKey } from './signature.ts';
import type { SignerIdentity } from './types.ts';

export type KeyLifecycleStatus = 'active' | 'deprecated' | 'revoked';

export interface TrustRegistryKey {
  kid: string;
  publicKey: string;
  status: KeyLifecycleStatus;
  activatedAt: string;
  deprecatedAt: string | null;
  revokedAt: string | null;
  /** Identity the `kid` is bound to (spec §8.3.3). Verify check #14 cross-checks
   *  a package's envelope-side `signer.identifier` against this. Optional:
   *  legacy registries omit it, and verifiers then skip the cross-check (treating
   *  the binding as `legacy_embedded`). */
  signerIdentity?: SignerIdentity;
}

export interface TrustRegistry {
  keys: TrustRegistryKey[];
}

export const KEY_TRUST_STATUSES = [
  'active',                // active key — package is trusted
  'deprecated_valid',      // deprecated key, but package was signed before deprecation
  'deprecated_invalid',    // deprecated key, but package was signed after deprecation
  'revoked',               // revoked key — package is never trusted
  'unknown_status',        // listed with a status the specification does not define
  'unknown_key',           // the registry does not list the key
  'registry_unavailable',  // registry could not be loaded
  'legacy_embedded',       // signed with an embedded key, no registry kid stored
  'self_certified',        // key-derived identifier matches the key; no registry vouches (hub ADR-0030 §3)
] as const;
export type KeyTrustStatus = (typeof KEY_TRUST_STATUSES)[number];

/**
 * Where a supplied registry came from (hub ADR-0030 §4 rule 3). This module
 * still has no opinion on HOW a registry is obtained; the caller states it,
 * because for a signer with a key-derived identifier the answer decides what
 * the registry may do:
 *   - `declared-url` — fetched from the view's declared `trustRegistryUrl` (or
 *     `trustRegistryUrlLegacy`). Its verdict about the key stands.
 *   - `bundle` — carried in the bundle (the `?inline=1` form's
 *     `trustRegistry`), or obtained any other way. It may lower a
 *     self-certified signer's status (`revoked`, `deprecated_invalid`,
 *     `unknown_status`) and never raise it.
 * A registry supplied with no stated provenance is treated as `bundle`.
 * Signers whose identifier is not key-derived are unaffected by provenance.
 */
export const TRUST_REGISTRY_PROVENANCES = ['declared-url', 'bundle'] as const;
export type TrustRegistryProvenance = (typeof TRUST_REGISTRY_PROVENANCES)[number];

export interface KeyTrustResult {
  status: KeyTrustStatus;
  /** `true` iff the status is `active` or `deprecated_valid`. Legacy-embedded
   *  and self-certified signatures are intentionally surfaced as
   *  `verified: false` because no trust registry vouches for them — the UI
   *  renders them as neutral rather than failed. */
  verified: boolean;
  /** The registry `kid` when available. Omitted for `legacy_embedded` /
   *  pre-registry packages because the signature has no kid to report. */
  kid?: string;
  activatedAt?: string;
  deprecatedAt?: string | null;
  revokedAt?: string | null;
}

/**
 * Build a `KeyTrustResult` for a package whose signature predates the trust
 * registry: a pre-v0.1 package whose envelope has a public key and no `kid`, and
 * whose key no entry lists. The embedded key verified the signature
 * mathematically, and no registry vouches for it.
 */
export function legacyEmbeddedKeyTrust(): KeyTrustResult {
  return { status: 'legacy_embedded', verified: false };
}

/** The statuses an entry can have, the most restrictive first. `unknown_status` stands
 *  for every value §8.3.3 does not define, an absent one included. */
const MOST_RESTRICTIVE_FIRST = ['revoked', 'unknown_status', 'deprecated', 'active'] as const;
type EntryStatus = (typeof MOST_RESTRICTIVE_FIRST)[number];

function entryStatusOf(entry: TrustRegistryKey): EntryStatus {
  const status: unknown = entry.status;
  return status === 'active' || status === 'deprecated' || status === 'revoked' ? status : 'unknown_status';
}

const RFC3339_DATE_TIME = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(?:Z|[+-]([01]\d|2[0-3]):[0-5]\d)$/i;

/** An entry's `deprecatedAt` in milliseconds: an RFC 3339 date-time with a time of day
 *  and an offset (spec §8.3.3). Null for anything else, and for a date or a time of day
 *  that does not exist. */
function deprecationTimeOf(entry: TrustRegistryKey): number | null {
  const value: unknown = entry.deprecatedAt;
  const parts = typeof value === 'string' ? RFC3339_DATE_TIME.exec(value) : null;
  if (!parts) return null;
  const [year, month, day, hour, minute, second] = parts.slice(1, 7).map(Number) as [number, number, number, number, number, number];
  // A Date rolls 30 February over into March, so the parts are read back.
  const named = new Date(0);
  named.setUTCFullYear(year, month - 1, day);
  if (named.getUTCMonth() !== month - 1 || named.getUTCDate() !== day || hour > 23 || minute > 59 || second > 59) return null;
  return Date.parse((value as string).toUpperCase());
}

/** Negative when `a` is the more restrictive: by status, then, among `deprecated`
 *  entries, one with no date before the earliest date. */
function byRestriction(a: TrustRegistryKey, b: TrustRegistryKey): number {
  const status = entryStatusOf(a);
  const rank = MOST_RESTRICTIVE_FIRST.indexOf(status) - MOST_RESTRICTIVE_FIRST.indexOf(entryStatusOf(b));
  if (rank !== 0 || status !== 'deprecated') return rank;
  const [x, y] = [deprecationTimeOf(a) ?? -Infinity, deprecationTimeOf(b) ?? -Infinity];
  return x === y ? 0 : x - y;
}

/**
 * The entries that decide the envelope's key (spec §8.3.3, Lookup): of those that list
 * it, the most restrictive, and every entry equally so. An entry lists the key when its
 * `kid` is the envelope's, character for character, and its `publicKey` decodes to the
 * same bytes. With no `kid`, the key alone is looked up. Empty when none lists it.
 */
export function decidingEntries(
  registry: TrustRegistry,
  publicKey: string,
  kid: string | undefined,
): TrustRegistryKey[] {
  const listed = registry.keys.filter((k) => (kid === undefined || k.kid === kid) && samePublicKey(k.publicKey, publicKey));
  const first = [...listed].sort(byRestriction)[0];
  return first ? listed.filter((k) => byRestriction(k, first) === 0) : [];
}

/**
 * What the key document says of a `(kid, publicKey)` pair, or, when the envelope has no
 * `kid`, of the key alone (spec §8.3.3):
 *   - `active` → trusted.
 *   - `deprecated` → trusted only when a proved time (`provedTimeOf`) is earlier than
 *     `deprecatedAt` (preventive rotation — pre-deprecation signatures remain
 *     valid, signatures after the rotation point do not). An equal time is not earlier.
 *   - `revoked` → never trusted (compromise — any signature during the exposure
 *     window is treated as suspect).
 *   - a status the specification does not define → never trusted.
 *   - not listed → never trusted.
 * When several entries list the key, the most restrictive decides (`decidingEntries`).
 *
 * The registry is passed in rather than fetched here so the caller can cache it
 * and so the function stays pure for unit testing.
 */
export function verifyKeyTrust(
  publicKey: string,
  kid: string | undefined,
  /** The package's proved time (spec §8.3.3), in seconds since epoch. `undefined`
   *  when it has none. A time the signer wrote is not one. */
  provedTime: number | undefined,
  registry: TrustRegistry | undefined,
): KeyTrustResult {
  return keyTrustAt(publicKey, kid, provedTime === undefined ? undefined : provedTime * 1000, registry);
}

/** `verifyKeyTrust`, with the proved time in milliseconds. */
export function keyTrustAt(
  publicKey: string,
  kid: string | undefined,
  signedBefore: number | undefined,
  registry: TrustRegistry | undefined,
): KeyTrustResult {
  const named = kid !== undefined ? { kid } : {};
  if (!registry) return { status: 'registry_unavailable', verified: false, ...named };

  const match = decidingEntries(registry, publicKey, kid)[0];
  if (!match) return { status: 'unknown_key', verified: false, ...named };

  const found = { kid: match.kid, activatedAt: match.activatedAt };
  switch (entryStatusOf(match)) {
    case 'revoked':
      return { status: 'revoked', verified: false, ...found, revokedAt: match.revokedAt };
    case 'unknown_status':
      return { status: 'unknown_status', verified: false, ...found };
    case 'deprecated': {
      // Without a deprecation date the time-bounded rule cannot be evaluated, so fail
      // closed.
      if (!match.deprecatedAt) return { status: 'deprecated_invalid', verified: false, kid: match.kid };
      // Without a proved time the package cannot be shown to have been signed before
      // the deprecation either — fail closed.
      const deprecatedAt = deprecationTimeOf(match);
      const before = deprecatedAt !== null && signedBefore !== undefined && signedBefore < deprecatedAt;
      return { status: before ? 'deprecated_valid' : 'deprecated_invalid', verified: before, ...found, deprecatedAt: match.deprecatedAt };
    }
    case 'active':
      return { status: 'active', verified: true, ...found };
  }
}

/**
 * Structural validation of a parsed trust-registry document. Pure, so both the
 * server loader and WS3's browser fetch can validate before trusting the keys.
 * Mirrors the shape the server loader enforced inline.
 */
export function validateRegistry(data: unknown): TrustRegistry | undefined {
  if (
    typeof data === 'object' &&
    data !== null &&
    Array.isArray((data as { keys?: unknown[] }).keys) &&
    (data as { keys: TrustRegistryKey[] }).keys.every(
      (k) => typeof k?.kid === 'string' && typeof k?.publicKey === 'string',
    )
  ) {
    return data as TrustRegistry;
  }
  return undefined;
}
