// Trust-signal vocabulary — the severity taxonomy that turns each verify-core
// status into a calm, plain-language signal. Ported from civic-ai-tools-website
// (#110) for the typedstandards.org verifier (#116 WS3 Phase C).
//
// One idea threads the trust-communication surface: every verification status
// renders as `{ tier, icon, plain-language one-liner }`, defined once here and
// reused. The load-bearing requirement is that a pre-v0.1 (legacy) package — which
// produces many "not ok but expected" statuses — reads CALM, never as a string of
// failures.
//
// Total coverage holds *by construction*: each status space is keyed with
// `Record<Status, ...>`, so a status added upstream grows the union type and the
// compiler then demands a tier here. The status TYPES are imported from the
// published @typedstandards/verify-core — the single source of the check verdicts
// — so this copy of the vocabulary is structurally pinned to the package's status
// unions and cannot silently drift from the checks it describes. The imports are
// TYPE-ONLY, so this module carries no runtime dependency on the verify core: it is
// pure data, safe to import from a client component.
//
// Design principles cited by number: P1 disclosure ≠ validation, P3 no false
// precision, P5 narrative bridge, P9 user language.

import type {
  EnvelopeIntegrityResult,
  ContentCanonicalizationStatus,
  ContentHashStatus,
  KeyTrustStatus,
  TypeResolutionStatus,
  SignerIdentityCheckStatus,
  CaptureMethodVocabStatus,
  LifecycleStatus,
  LifecycleSource,
  AttestationAuthorizationStatus,
  BlobRefVerifyReason,
  CaptureMethod,
  ContentProfileStatus,
  RekorCheck,
  RekorCheckStatus,
  Rfc3161FailReason,
  SignatureFailReason,
  SigningKeyIdConsistencyStatus,
  SystemPromptStatus,
} from '@typedstandards/verify-core';

// --- Tiers ---------------------------------------------------------------

/**
 * The four severity tiers. "Not `ok`" does not mean "broken":
 *   - `verified`  — green; an affirmative check passed.
 *   - `normal`    — neutral/calm/informational. "Not ok" but EXPECTED (every
 *                   pre-v0.1 legacy status lands here). NOT a warning.
 *   - `attention` — amber; something UNCONFIRMED / unrecognized, not proven-bad.
 *   - `alarm`     — red; a genuine integrity failure.
 */
export type TrustTier = 'verified' | 'normal' | 'attention' | 'alarm';

/** The four in-house glyphs, one per tier. Names only — the SVGs live in the
 *  presentational `<TrustSignal>` component (client-side). */
export type TrustIconName = 'check' | 'info' | 'warning' | 'error';

export interface TrustSignalDescriptor {
  tier: TrustTier;
  /** The glanceable plain-language one-liner (P5 glance layer, P9 user
   *  language). Disclosure, never validation (P1). */
  label: string;
  /** Optional expand-on-demand sentence (P5 narrative bridge / P8). */
  detail?: string;
}

export interface TierMeta {
  /** The tier's default glyph (overridable per-instance in the component). */
  icon: TrustIconName;
  /** CSS custom-property reference for the tier color (globals.css). */
  colorVar: string;
  /** aria-label applied to the tier glyph. */
  ariaLabel: string;
}

/**
 * Canonical tier → { icon, color, aria } mapping. The single source of truth for
 * tier visuals: the `<TrustSignalBadge>` component consumes this directly (it is a
 * client-safe value because this module is pure data). The color tokens are the
 * typedstandards.org `--trust-*` design tokens defined in globals.css.
 */
export const TIER_META: Record<TrustTier, TierMeta> = {
  verified: { icon: 'check', colorVar: 'var(--trust-verified)', ariaLabel: 'Verified' },
  normal: { icon: 'info', colorVar: 'var(--trust-normal)', ariaLabel: 'Informational' },
  attention: { icon: 'warning', colorVar: 'var(--trust-attention)', ariaLabel: 'Attention' },
  alarm: { icon: 'error', colorVar: 'var(--trust-alarm)', ariaLabel: 'Alarm' },
};

/** A descriptor plus the icon its tier resolves to — the full `status →
 *  { tier, icon, copy }` shape. */
export interface ResolvedTrustSignal extends TrustSignalDescriptor {
  icon: TrustIconName;
}

/** Attach the tier's default icon to a descriptor. */
export function toResolvedSignal(d: TrustSignalDescriptor): ResolvedTrustSignal {
  return { ...d, icon: TIER_META[d.tier].icon };
}

// --- Boolean-state normalizers -------------------------------------------
//
// Several verify checks are tri-state booleans (true / false / null) or
// bi-state (true / false). We key their signal maps on string forms so the
// maps stay plain data and the coverage test can enumerate them.

export type BiStateKey = 'true' | 'false';
export type TriStateKey = 'true' | 'false' | 'null';

export const BI_STATE_KEYS: readonly BiStateKey[] = ['true', 'false'];
export const TRI_STATE_KEYS: readonly TriStateKey[] = ['true', 'false', 'null'];

export function biKey(v: boolean): BiStateKey {
  return v ? 'true' : 'false';
}
export function triKey(v: boolean | null | undefined): TriStateKey {
  return v === null || v === undefined ? 'null' : v ? 'true' : 'false';
}

// =========================================================================
// Per-check status → descriptor maps, ordered by spec §9.2 check number.
// =========================================================================

// --- #1 Envelope integrity (TRI-STATE: verified / altered / unavailable) --
//
// The boolean conflation is gone (verify-core 0.7.0 / #21). A package whose content
// is UNAVAILABLE — a content-private record whose commitment omits the location, or
// a stated location whose bytes couldn't be fetched — cannot have its envelope hash
// recomputed, and that is NOT tampering. verify-core reports `envelopeIntegrity` as
// `{ status, reason }`; this resolver maps the FOUR readings onto tiers:
//   - verified                  → green     (bytes present, hash matches)
//   - altered                   → ALARM     (bytes present, hash MISMATCHES — real tampering)
//   - unavailable + private     → NEUTRAL   (content private — N/A; same calm family as
//                                            "no timestamp"; never amber/red)
//   - unavailable + unfetchable → attention (an availability problem — unconfirmed, not bad)

export const ENVELOPE_INTEGRITY_VERIFIED: TrustSignalDescriptor = {
  tier: 'verified',
  label: 'Contents unchanged since signing',
  detail: 'The bytes of this package match the hash that was signed.',
};
// Load-bearing twin of VERIFIED, opposite tier — the bytes were fetched and do NOT
// hash to the signed value. This is the only envelope-integrity case that alarms.
export const ENVELOPE_INTEGRITY_ALTERED: TrustSignalDescriptor = {
  tier: 'alarm',
  label: 'Contents changed since signing',
  detail:
    'The recomputed hash does not match the signed package — it may have been altered.',
};
// Content private by design (the commitment redacted the location). NEUTRAL, never a
// failure. Vocabulary-NEUTRAL copy on purpose: it says "content private", NOT "sealed"
// — the committed→sealed UI rename (ADR-0016) is a separate post-demo sweep.
export const ENVELOPE_INTEGRITY_CONTENT_PRIVATE: TrustSignalDescriptor = {
  tier: 'normal',
  label: 'Content is private — integrity can’t be recomputed here',
  detail:
    'This package’s content is private, so its bytes can’t be fetched and the envelope hash can’t be recomputed here. The public commitment — signature, signing key, timestamp, and transparency-log entry — is still fully verifiable.',
};
// A present location whose bytes couldn't be retrieved (404 / network). Attention, not
// alarm: an availability gap is unconfirmed, not proof of alteration.
export const ENVELOPE_INTEGRITY_UNAVAILABLE: TrustSignalDescriptor = {
  tier: 'attention',
  label: 'Content could not be retrieved',
  detail:
    'This package names a content location, but its bytes could not be fetched, so the envelope hash was not recomputed. This is an availability problem, not proof of alteration.',
};

/** Resolve the tri-state envelope-integrity verdict (#1). The `unavailable` status
 *  splits on `reason`: a by-design `private` redaction is the calm NEUTRAL reading,
 *  an `unfetchable` location is the Attention reading. Only `altered` alarms. */
export function resolveEnvelopeIntegrity(
  integrity: EnvelopeIntegrityResult,
): TrustSignalDescriptor {
  switch (integrity.status) {
    case 'verified':
      return ENVELOPE_INTEGRITY_VERIFIED;
    case 'altered':
      return ENVELOPE_INTEGRITY_ALTERED;
    case 'unavailable':
      return integrity.reason === 'private'
        ? ENVELOPE_INTEGRITY_CONTENT_PRIVATE
        : ENVELOPE_INTEGRITY_UNAVAILABLE;
  }
}

// --- #2 Signature mathematics (signatureValid: boolean | null) -----------

export const SIGNATURE_SIGNALS: Record<TriStateKey, TrustSignalDescriptor> = {
  true: {
    tier: 'verified',
    label: 'Valid cryptographic signature',
    detail: 'The signature verifies against the signing key.',
  },
  false: {
    tier: 'alarm',
    label: 'Signature does not verify',
    detail: 'The signature could not be validated against the signing key.',
  },
  null: {
    tier: 'alarm',
    label: 'Not signed',
    detail: 'No signature was supplied, so the record is rejected.',
  },
};

/** Why #2 failed, in words (spec §8.3.1). Keyed by verify-core's reason. */
export const SIGNATURE_FAIL_REASON_LABELS: Record<SignatureFailReason, string> = {
  unsupported_algorithm: 'the algorithm label is neither Ed25519ph nor Ed25519',
  signature_malformed: 'the signature is not the padded standard base64 of 64 bytes',
  public_key_malformed: 'the public key is not the padded standard base64 of an Ed25519 key in DER form',
  signature_mismatch: 'the signature does not match the package hash and the signing key',
};
export const resolveSignature = (v: boolean | null): TrustSignalDescriptor =>
  SIGNATURE_SIGNALS[triKey(v)];

// --- #3 Content canonicalization rule resolution -------------------------

export const CONTENT_CANONICALIZATION_SIGNALS: Record<
  ContentCanonicalizationStatus,
  TrustSignalDescriptor
> = {
  ok: { tier: 'verified', label: 'Canonicalization rule recognized' },
  implicit: {
    tier: 'normal',
    label: 'Canonicalization inferred (earlier-format package)',
    detail:
      'This package predates explicit canonicalization labeling; the rule was inferred from its content profile.',
  },
  unknown_canonicalization_rule: {
    tier: 'attention',
    label: 'Unrecognized canonicalization rule',
    detail:
      'This package names a canonicalization rule this verifier does not recognize, so its content hash cannot be recomputed.',
  },
};

// --- #4 Content hash verification (THE load-bearing split) ---------------

export const CONTENT_HASH_SIGNALS: Record<ContentHashStatus, TrustSignalDescriptor> = {
  ok: {
    tier: 'verified',
    label: 'Content matches its fingerprint',
    detail: 'The off-log content hashes to the value the signature covers.',
  },
  // Load-bearing: applies to EVERY pre-v0.1 package. Must read calm.
  legacy_relabeled: {
    tier: 'normal',
    label: 'Earlier-format content fingerprint',
    detail:
      'This package predates multi-hash content fingerprints; its original single hash is shown as-is, and its integrity is established by the envelope check.',
  },
  // Load-bearing: the same check as legacy_relabeled, opposite tier — off-log
  // content was altered after signing.
  content_hash_mismatch: {
    tier: 'alarm',
    label: 'Content does not match its fingerprint',
    detail:
      'The off-log content does not hash to the signed value — it may have been altered.',
  },
  unresolved_rule: {
    tier: 'attention',
    label: 'Content hash not recomputed (unknown rule)',
    detail:
      'The canonicalization rule could not be resolved, so the content hash was not recomputed.',
  },
  contentHash_no_supported_algorithm: {
    tier: 'attention',
    label: 'Content hash uses an unsupported algorithm',
    detail:
      'The content fingerprint lists only hash algorithms this verifier cannot compute, so it could not be confirmed.',
  },
  // raw-bytes/v1 with a BlobRef output: the file could not be obtained, so its
  // bytes were not hashed. Unconfirmed, not altered — the tier the envelope check
  // gives an unfetchable content location.
  content_bytes_unavailable: {
    tier: 'attention',
    label: 'Content file not checked',
    detail:
      'The file this package fingerprints could not be obtained, so its bytes were not hashed and the content fingerprint was not checked.',
  },
};

/** #4 under raw-bytes/v1 on a fully offline run (#105, ruling A): the file the package
 *  fingerprints is stored separately and was not requested. */
export const CONTENT_FILE_NOT_CHECKED_OFFLINE: TrustSignalDescriptor = {
  tier: 'attention',
  label: 'Content file not checked offline',
  detail:
    'The file this package fingerprints is stored separately. An offline check requests nothing, so its bytes were not hashed and the content fingerprint was not checked. Verify the record by its URL to check it.',
};

// --- #5 Trust-registry verdict (keyTrust) --------------------------------

export const KEY_TRUST_SIGNALS: Record<KeyTrustStatus, TrustSignalDescriptor> = {
  active: {
    tier: 'verified',
    label: 'Signed with an active registered key',
    detail: 'The signing key is listed and active in the publisher’s trust registry.',
  },
  deprecated_valid: {
    tier: 'normal',
    label: 'Signed before the key was rotated out',
    detail:
      'The signing key has since been rotated out, but this package was signed while it was still valid.',
  },
  deprecated_invalid: {
    tier: 'alarm',
    label: 'Not shown to be signed before the key was rotated out',
    detail:
      'The signing key was deprecated, and no verified timestamp or log time shows that this package was signed before that — it is not trusted.',
  },
  revoked: {
    tier: 'alarm',
    label: 'Signed with a revoked key',
    detail: 'The signing key has been revoked — this package is not trusted.',
  },
  unknown_status: {
    tier: 'alarm',
    label: 'Signing key listed with an undefined status',
    detail:
      'The trust registry lists the signing key with a status other than active, deprecated or revoked — this package is not trusted.',
  },
  unknown_key: {
    tier: 'alarm',
    label: 'Signing key not in the trust registry',
    detail:
      'The trust registry does not list the signing key — this package is not trusted.',
  },
  registry_unavailable: {
    tier: 'attention',
    label: 'Trust registry could not be reached',
    detail: 'The trust registry could not be loaded, so the key status was not checked.',
  },
  // Load-bearing: any package signed with an embedded key that carries no
  // registry kid — genuinely-old packages AND recent ones signed before kid
  // storage. Must read calm. Speaks ONLY to key trust (P7): the signature
  // itself is check #2 and is never asserted here (older copy claimed "its
  // signature verified against its embedded key", which contradicted a #2
  // failure on any no-kid package whose signature did not verify).
  legacy_embedded: {
    tier: 'normal',
    label: 'Signed with an embedded key (not in the trust registry)',
    detail:
      'The signature uses an embedded public key that is not listed in the publisher’s trust registry, so it cannot vouch for it.',
  },
  // Hub ADR-0030 §10: calm, never `verified` — the identifier proves the same
  // key signed, not who holds it.
  self_certified: {
    tier: 'normal',
    label: 'Signed with a self-certifying key',
    detail:
      "The signer's identifier is derived from the signing key, so it proves that the same key signed everything under this identifier — not who holds the key. No registry vouches for it, and the key cannot be rotated or revoked.",
  },
};

/**
 * #5 under a key-derived signer identifier (hub ADR-0030 §4 rule 3, as amended
 * at G2) when verify-core returns `registry_unavailable` and a registry was read
 * from the bundle: it listed the key with a verdict that would raise the status,
 * which verify-core set aside, or it did not list the key. That status's own sentence
 * ("could not be loaded") does not describe either case, so the site renders this
 * descriptor in its place. Same tier as `registry_unavailable`; no new status.
 */
export const KEY_TRUST_BUNDLE_REGISTRY_NOT_USED: TrustSignalDescriptor = {
  tier: 'attention',
  label: 'Key status not established — the bundle’s registry was not used',
  detail:
    'A trust registry came with this bundle, but a registry carried in the bundle cannot raise the key status of a signer whose identifier is derived from its key. Only a registry fetched from the URL the record declares can. The key status was not established.',
};

/**
 * The same, for a registry that was fetched: it does not list the key, or it was
 * read from a URL that is not https:, which can raise no status. Same tier as
 * `registry_unavailable`; no new status.
 */
export const KEY_TRUST_REGISTRY_DOES_NOT_ESTABLISH: TrustSignalDescriptor = {
  tier: 'attention',
  label: 'Key status not established by the trust registry',
  detail:
    'The trust registry was read, but it does not list the signing key, or it was not read from an https: address. The signer’s identifier is derived from its key, so this is not a failure. The key status was not established.',
};

/**
 * #5 when the registry that lists the key was supplied with the record — carried
 * in it, or read from a URL that is not https: — for a signer whose identifier is
 * not key-derived (#78). Whoever made the record could have written that registry,
 * so a status it confirms (`active`, `deprecated_valid`) is rendered with this
 * descriptor, never with the one a registry fetched from the declared https: URL
 * earns. A status it lowers keeps its own reading. No new status: verify-core's
 * status is shown beside it unchanged.
 */
export const KEY_TRUST_SUPPLIED_REGISTRY: TrustSignalDescriptor = {
  tier: 'attention',
  label: 'Signing key listed in a registry the record supplied',
  detail:
    'The trust registry that lists this key was supplied with the record — carried in it, or read from a URL that is not https: — so whoever made the record could have written it. It was not checked against the publisher’s domain, so the key is not confirmed as the publisher’s.',
};

/**
 * Calm reading for a package with NO signing key at all. The verify route emits
 * `keyTrust: null` only for an unsigned package (it co-occurs with
 * `signatureValid: null`), so "no key to check" is an expected, Normal state —
 * never a failure. Defined here, not hand-rolled in the component, so the tier
 * decision keeps a single source of truth.
 */
export const NO_SIGNING_KEY_SIGNAL: TrustSignalDescriptor = {
  tier: 'normal',
  label: 'No signing key',
  detail:
    'This package carries no signing key, so there is nothing to check against the trust registry.',
};

/** Resolve the trust-registry verdict, folding the unsigned (`null`) case into
 *  the calm `NO_SIGNING_KEY_SIGNAL` so consumers never branch on a missing key. */
export function resolveKeyTrust(
  keyTrust: { status: KeyTrustStatus } | null | undefined,
): TrustSignalDescriptor {
  return keyTrust ? KEY_TRUST_SIGNALS[keyTrust.status] : NO_SIGNING_KEY_SIGNAL;
}

// --- #6 Envelope kid = metadata.signingKeyId (spec §9.2 #6, §8.3.1) ------
//
// verify-core reports the check since sprint #98 P1 (`signingKeyIdConsistency`).
// The envelope is not covered by the signature and `metadata.signingKeyId` is, so a
// difference is the one failing status: §8.3.1 requires the two to be equal and the
// specification reads a difference as envelope drift. It is alarm, and it is in the
// verdict's alarm set (`rollupVerdict`), as the #14 identity mismatch is. A `kid` the
// package does not bind is unconfirmed (attention); no `kid` at all leaves nothing to
// compare (calm: earlier-format packages, and optional for a key-derived signer).

export const SIGNING_KEY_ID_SIGNALS: Record<SigningKeyIdConsistencyStatus, TrustSignalDescriptor> = {
  ok: {
    tier: 'verified',
    label: 'Envelope key id matches the signed package',
    detail: 'The signature envelope’s kid equals the metadata.signingKeyId inside the signed package.',
  },
  signingKeyId_mismatch: {
    tier: 'alarm',
    label: 'Envelope key id does not match the signed package',
    detail:
      'The signature envelope’s kid differs from the metadata.signingKeyId the package signs. The envelope is not covered by the signature, so it may have been changed after signing — do not trust.',
  },
  signingKeyId_absent: {
    tier: 'attention',
    label: 'Envelope key id not bound by the package',
    detail:
      'The signature envelope carries a kid, but the signed package states no metadata.signingKeyId, so nothing signed confirms it. The standard requires the field; its absence is unconfirmed, not evidence of a change.',
  },
  kid_absent: {
    tier: 'normal',
    label: 'No envelope key id to compare',
    detail:
      'The signature envelope carries no kid, so there is nothing to compare. Earlier-format packages carry none, and it is optional for a signer whose identifier is derived from its key.',
  },
};

// --- #7 RFC 3161 timestamp (DEEP: chain-verified to a pinned TSA root) ----
// As of verify-core 0.6.0 (#119 P2b) the token is cryptographically verified
// offline — TSA signature + embedded cert chain to the pinned FreeTSA root — not
// merely detected. So the signal is driven by that verdict, not presence: a present-
// but-unverified (e.g. forged) token reads as alarm, an absent one stays calm. A token
// whose reason is caveat-class reads attention, as its headline does (#104); the
// class is `timestampReasonClass` below, which the headline reads too (#94).

export const TIMESTAMP_SIGNALS = {
  verified: {
    tier: 'verified',
    label: 'Timestamped',
    detail:
      'Carries an RFC 3161 timestamp token, cryptographically chain-verified to the pinned FreeTSA root — fixing when these bytes existed.',
  },
  failed: {
    tier: 'alarm',
    label: 'Timestamp did not verify',
    detail:
      'A timestamp token is present, but its TSA signature or certificate chain did not verify against the pinned root.',
  },
  unconfirmed: {
    tier: 'attention',
    label: 'Timestamp not confirmed against a pinned authority',
    detail:
      'A timestamp token is present, but this verifier could not confirm it against an authority it pins: the authority, its chain, or an algorithm is outside what this verifier pins or checks. That is a limit of this verifier, not a fault found in the token.',
  },
  absent: {
    tier: 'normal',
    label: 'No timestamp',
    detail: 'This package carries no timestamp token (common for earlier-format packages).',
  },
} as const satisfies Record<string, TrustSignalDescriptor>;

/**
 * Read check #7 for its row. A token that did not verify reads `unconfirmed`
 * (attention) only when `timestampReasonClass` classes its `reason` as `caveats`
 * (#104, ruling C). A fail-class reason, no reason, a reason this site does not know,
 * and a token present but not evaluated (`rfc3161Verified` null) read `failed` (alarm).
 */
export const resolveTimestamp = (
  hasTimestamp: boolean,
  rfc3161Verified: boolean | null,
  reason?: string,
): TrustSignalDescriptor =>
  !hasTimestamp
    ? TIMESTAMP_SIGNALS.absent
    : rfc3161Verified === true
      ? TIMESTAMP_SIGNALS.verified
      : rfc3161Verified === false && timestampReasonClass(reason) === 'caveats'
        ? TIMESTAMP_SIGNALS.unconfirmed
        : TIMESTAMP_SIGNALS.failed;

/** What a timestamp token that did not verify does to the verdict. */
export type TimestampFailureClass = 'fails' | 'caveats';

/**
 * #94, ruling D1 as amended (sprint #98): each reason verify-core reports for a token
 * that did not verify, classified by the reason alone. Since verify-core's P1b the
 * reason names the token's own faults before the chain's, so a chain reason is
 * reported only beneath a TSA signature that verifies and a signing certificate
 * valid at genTime.
 *
 * `fails` — the token does not verify for this package, and the package fails:
 * it does not parse, does not bind this package's hash, carries no timestamping
 * signing certificate, its signing certificate is not valid at genTime, its TSA
 * signature does not verify, or a link in its chain carries a signature that does
 * not verify (`chain_signature_invalid`, #100).
 *
 * `caveats` — the only fault is this verifier's policy, and the headline is caveated:
 * an algorithm it does not check (including a signing key outside P-384, and a chain
 * link signed with an algorithm the chain validator does not implement), a root it
 * does not pin, intermediates it lacks, or an intermediate or root not valid at
 * genTime.
 *
 * The `satisfies` clause makes a reason verify-core adds a compile error here, and
 * `timestamp-classification.test.ts` fails on one at run time, read from verify-core's
 * `RFC3161_FAIL_REASONS`. It also holds each class to the status verify-core's
 * `RFC3161_REASON_STATUS` gives the reason, which decides the headline.
 */
export const TIMESTAMP_FAILURE_CLASS = {
  parse_error: 'fails',
  imprint_mismatch: 'fails',
  no_message_digest: 'fails',
  content_not_bound: 'fails',
  no_signing_cert: 'fails',
  eku_not_timestamping: 'fails',
  genTime_outside_validity: 'fails',
  signature_invalid: 'fails',
  chain_signature_invalid: 'fails',
  unexpected_algorithm: 'caveats',
  untrusted_root: 'caveats',
  chain_incomplete: 'caveats',
  chain_algorithm_unsupported: 'caveats',
  chain_outside_validity: 'caveats',
} as const satisfies Record<Rfc3161FailReason, TimestampFailureClass>;

/** The class `TIMESTAMP_FAILURE_CLASS` gives `reason`, or `undefined` for no reason or
 *  one it does not name. The #7 row (`resolveTimestamp`) and the headline
 *  (`classifyTimestamp`) both read the class here, so they cannot disagree about it. */
export function timestampReasonClass(reason: string | undefined): TimestampFailureClass | undefined {
  return reason !== undefined && Object.prototype.hasOwnProperty.call(TIMESTAMP_FAILURE_CLASS, reason)
    ? TIMESTAMP_FAILURE_CLASS[reason as Rfc3161FailReason]
    : undefined;
}

/** How the verdict reads the timestamp: absent (calm), verified (green), or a token
 *  that did not verify, which fails the package or caveats it. */
export type TimestampReading = 'absent' | 'verified' | TimestampFailureClass;

/**
 * Read check #7 for the verdict (#94). A token that did not verify fails the package
 * only when its reason is one `TIMESTAMP_FAILURE_CLASS` classes as `fails`. verify-core
 * sets a reason on every token it evaluates and does not verify; a result with no
 * reason (hand-built, or from an older result shape) and a token present but not
 * evaluated (no package hash to check it against) read as caveats, as does a reason
 * this site does not know — a code the classification guard would have caught.
 */
export function classifyTimestamp(
  hasTimestamp: boolean,
  rfc3161: { verified: boolean; reason?: string } | null | undefined,
): TimestampReading {
  if (!hasTimestamp) return 'absent';
  if (!rfc3161) return 'caveats';
  if (rfc3161.verified) return 'verified';
  return timestampReasonClass(rfc3161.reason) ?? 'caveats';
}

/** The #7 row's plain reading of a failure class, beside the reason code. */
export const TIMESTAMP_FAILURE_NOTES: Record<TimestampFailureClass, string> = {
  fails: 'the token does not verify for this package, so the package fails',
  caveats:
    'a limit of this verifier — an authority it does not pin, a chain it cannot complete or check, or an algorithm it does not check — not a fault of the token',
};

// --- #8 Transparency-log inclusion (DEEP: offline Merkle inclusion) -------
// As of verify-core 0.6.0 (#119 P1), when an inclusion proof is carried the entry's
// RFC 6962 Merkle path is recomputed and the signed checkpoint is verified against a
// pinned Rekor log key — offline, no network. `included` is that strong verdict.
// Packages without a carried proof fall back to `matched` (online hash-parity). An
// unreachable log, an incomplete proof and a checkpoint of a log this verifier does not
// pin are `unconfirmed` (Attention). A proof supplied in full that does not hold for this
// package, or an entry of the log that is another package's, is `failed` (Alarm; spec
// §9.2 check #8). verify-core decides which it is (`rekorCheck`).

export const REKOR_SIGNALS = {
  included: {
    tier: 'verified',
    label: 'Recorded in a public transparency log',
    detail:
      'Merkle inclusion verified offline against the log’s signed checkpoint — this entry is in a log the Sigstore key vouches for.',
  },
  matched: {
    tier: 'verified',
    label: 'Recorded in a public transparency log',
    detail:
      'A matching entry was confirmed in the Sigstore Rekor transparency log (entry-hash parity; no inclusion proof was carried for offline recomputation).',
  },
  failed: {
    tier: 'alarm',
    label: 'Transparency-log proof did not verify',
    detail:
      'A transparency-log proof is supplied and does not hold for this package: the entry is another package’s, its path does not lead to the stated root, or the log’s signed checkpoint does not match it.',
  },
  unconfirmed: {
    tier: 'attention',
    label: 'Transparency-log entry not confirmed',
    detail:
      'This package references a transparency-log entry that could not be confirmed: the log may be unreachable, the proof incomplete, or the log one this verifier does not pin.',
  },
  absent: {
    tier: 'normal',
    label: 'Not in a transparency log',
    detail: 'This package was not recorded in a public transparency log.',
  },
} as const satisfies Record<RekorCheckStatus, TrustSignalDescriptor>;
export const resolveRekor = (check: RekorCheck): TrustSignalDescriptor => REKOR_SIGNALS[check.status];

// --- #9 BlobRef integrity (blobRefsVerified: boolean | null) -------------

export const BLOB_REFS_SIGNALS: Record<TriStateKey, TrustSignalDescriptor> = {
  true: {
    tier: 'verified',
    label: 'Referenced content verified',
    detail: 'Every externally-stored field matched its embedded fingerprint.',
  },
  false: {
    tier: 'alarm',
    label: 'Referenced content failed verification',
    detail: 'At least one externally-stored field did not match its fingerprint.',
  },
  null: {
    tier: 'normal',
    label: 'No referenced content',
    detail: 'This package stores all fields inline; there is nothing to fetch.',
  },
};
export const resolveBlobRefs = (v: boolean | null): TrustSignalDescriptor =>
  BLOB_REFS_SIGNALS[triKey(v)];

/**
 * #9 when every reference that failed could not be fetched (#89, ruling D2): an
 * availability problem, not alteration. Attention, the tier #4 gives the same fact
 * (`content_bytes_unavailable`) and #1 gives an unfetchable content location.
 */
export const BLOB_REFS_UNAVAILABLE: TrustSignalDescriptor = {
  tier: 'attention',
  label: 'Referenced content could not be retrieved',
  detail:
    'At least one externally-stored field could not be fetched, so its bytes were not checked against its fingerprint. This is an availability problem, not proof of alteration.',
};

/** #9 on a fully offline run (#105, ruling A): bundle mode requests nothing, so a
 *  referenced file is not fetched. Attention, as a file that could not be fetched is. */
export const BLOB_REFS_NOT_CHECKED_OFFLINE: TrustSignalDescriptor = {
  tier: 'attention',
  label: 'Referenced content not checked offline',
  detail:
    'This package references content stored separately. An offline check requests nothing, so that content was not fetched and its fingerprint was not checked. Verify the record by its URL to check it.',
};

/** Whether some reference failed and every failed one could not be fetched — the
 *  reading that caveats rather than fails (#89). A failed reference with no reason
 *  is read as a mismatch, as a failed check was before. */
export function blobRefsOnlyUnfetched(
  refs: readonly { ok: boolean; reason?: BlobRefVerifyReason }[],
): boolean {
  const failed = refs.filter((r) => !r.ok);
  return failed.length > 0 && failed.every((r) => r.reason === 'fetch_failed');
}

/** Resolve #9 from the check's verdict and its per-reference reasons (#89): a file
 *  that could not be fetched is attention; one fetched and not matching, or a
 *  malformed reference, is alarm. */
export function resolveBlobRefResults(
  verified: boolean | null,
  refs: readonly { ok: boolean; reason?: BlobRefVerifyReason }[],
): TrustSignalDescriptor {
  return verified === false && blobRefsOnlyUnfetched(refs) ? BLOB_REFS_UNAVAILABLE : resolveBlobRefs(verified);
}

/**
 * #9 BlobRef per-reference failure reasons, surfaced beneath the summary signal when
 * a reference fails. A reference that is malformed, or whose file was fetched and is
 * the wrong size or hash, is alarm. `fetch_failed` is attention (#89, ruling D2): a
 * file that cannot be fetched shows an availability problem, not alteration — the
 * reading #4 gives the same fact. The reference packager accepts a trace or an output
 * as a reference to content stored out of band, so an alarm here would describe a
 * storage outage to a reader as alteration.
 */
export const BLOB_REF_REASON_SIGNALS: Record<BlobRefVerifyReason, TrustSignalDescriptor> = {
  invalid_ref: {
    tier: 'alarm',
    label: 'Malformed content reference',
    detail: 'A referenced field does not carry a valid blob reference.',
  },
  fetch_failed: {
    tier: 'attention',
    label: 'Referenced content could not be retrieved',
    detail:
      'A referenced blob could not be fetched, so its integrity was not checked. This is an availability problem, not proof of alteration.',
  },
  size_mismatch: {
    tier: 'alarm',
    label: 'Referenced content is the wrong size',
    detail: 'A referenced blob does not match the size the package commits to.',
  },
  hash_mismatch: {
    tier: 'alarm',
    label: 'Referenced content does not match its fingerprint',
    detail: 'A referenced blob does not hash to the value the package commits to.',
  },
};

// --- #10 Lifecycle state -------------------------------------------------
//
// Lifecycle is a separate axis from cryptographic integrity (P7). No state is an
// integrity verdict, so all are calm. Whether lifecycle renders in the
// verify panel at all is left to #111 (the note explains the reasoning).

export const LIFECYCLE_STATE_SIGNALS: Record<LifecycleStatus, TrustSignalDescriptor> = {
  active: {
    tier: 'normal',
    label: 'Active',
    detail: 'This package has not been withdrawn.',
  },
  // NOT alarm — a withdrawal is a legitimate signed action. Prominence (a banner)
  // is the detail page's job, not the tier's.
  // The signed reason is a line of the #10 row.
  withdrawn: {
    tier: 'normal',
    label: 'Withdrawn by the publisher',
    detail: 'The publisher has withdrawn this package — a legitimate signed action.',
  },
  // The same tier as `withdrawn` (typedstandards#113 G0 D3): a supersession is a
  // legitimate signed action, and the successor is named in the #10 detail.
  superseded: {
    tier: 'normal',
    label: 'Superseded by the publisher',
    detail:
      'The publisher has replaced this package with a newer one and signed that replacement; rely on the successor instead. This package’s own signature still verifies.',
  },
};

/** `withdrawn`, read from the view's `lifecycle` member: the host's own statement, which
 *  no signature covers (specification §8.10.4). */
export const LIFECYCLE_WITHDRAWN_NOT_SIGNED: TrustSignalDescriptor = {
  tier: 'normal',
  label: 'Withdrawn',
  detail: 'This package is withdrawn. No signature covers this status.',
};

/** `active`, after a signed withdrawal and the signed reinstatement that lifts it
 *  (specification §8.10.1). */
export const LIFECYCLE_REINSTATED: TrustSignalDescriptor = {
  tier: 'normal',
  label: 'Active',
  detail: 'The publisher withdrew this package and later reinstated it.',
};

/** `active`, when the view's `lifecycle` member states a withdrawal and a reinstatement:
 *  the host's own statement, which no signature covers (specification §8.10.4). */
export const LIFECYCLE_REINSTATED_NOT_SIGNED: TrustSignalDescriptor = {
  tier: 'normal',
  label: 'Active',
  detail: 'This package was withdrawn and later reinstated. No signature covers this status.',
};

/** The words for a record's lifecycle state, by the source its status is read from, and
 *  for an active one by whether it was reinstated. */
export function resolveLifecycleState(life: { status: LifecycleStatus; source: LifecycleSource; reinstatedAt?: string }): TrustSignalDescriptor {
  const notSigned = life.source === 'legacy-columns';
  if (life.status === 'withdrawn' && notSigned) return LIFECYCLE_WITHDRAWN_NOT_SIGNED;
  // verify-core gives `reinstatedAt` only beside the withdrawal the reinstatement lifts.
  if (life.status === 'active' && life.reinstatedAt !== undefined) return notSigned ? LIFECYCLE_REINSTATED_NOT_SIGNED : LIFECYCLE_REINSTATED;
  return LIFECYCLE_STATE_SIGNALS[life.status];
}

export const LIFECYCLE_SOURCE_SIGNALS: Record<LifecycleSource, TrustSignalDescriptor> = {
  'attestation-chain': {
    tier: 'verified',
    label: 'Lifecycle confirmed from signed transitions',
    detail: 'Status was derived from independently-verified, signed lifecycle events.',
  },
  'legacy-columns': {
    tier: 'normal',
    label: 'The host\'s earlier-format record, which no signature covers',
    detail:
      'Status comes from the host\'s earlier-format record of a withdrawal or reinstatement. No signature covers it.',
  },
  none: {
    tier: 'normal',
    label: 'No lifecycle changes',
    detail: 'No withdrawal or reinstatement has been recorded.',
  },
};

/** `attestation-chain`, when no event in the chain counts toward the status. */
export const LIFECYCLE_SOURCE_NO_COUNTING_EVENT: TrustSignalDescriptor = {
  tier: 'normal',
  label: 'No carried event counts toward the status',
  detail: 'Lifecycle events are carried with this record, and none of them is one that changes its status.',
};

// #10 per-attestation signals. Integrity of a lifecycle event (signature,
// node-id) alarms when false — a forged or altered transition. The signer-match,
// timestamp, and Rekor checks are NOT failures when false: a non-signer-matched
// attestation is a legitimately-surfaced third-party event (§8.12.3, the
// publisher-only rule — it is shown but does not move the publisher's status), and
// the timestamp / Rekor checks are supplementary. (See the note's deviation log: the
// brief grouped signer-match with the integrity checks; the retention-asymmetry
// semantics and the existing verify.ts test place it at Normal.)
export const LIFECYCLE_ATTESTATION_SIGNATURE_SIGNALS: Record<
  TriStateKey,
  TrustSignalDescriptor
> = {
  true: { tier: 'verified', label: 'Lifecycle event signature verifies' },
  false: {
    tier: 'alarm',
    label: 'Lifecycle event signature does not verify',
    detail:
      'A withdrawal or reinstatement claims a signature that does not validate — a forged transition.',
  },
  null: {
    tier: 'alarm',
    label: 'Lifecycle event unsigned',
    detail: 'A lifecycle event names this record and carries no signature, so nothing shows that its signer made it.',
  },
};
export const LIFECYCLE_ATTESTATION_NODE_ID_SIGNALS: Record<BiStateKey, TrustSignalDescriptor> = {
  true: { tier: 'verified', label: 'Lifecycle event intact' },
  false: {
    tier: 'alarm',
    label: 'Lifecycle event has been altered',
    detail: 'A lifecycle event does not hash to its recorded id — it may have been tampered with.',
  },
};
/** A carried event that names another record is set aside (spec §8.8.1): reported, and
 *  no part of this record's lifecycle. */
export const LIFECYCLE_ATTESTATION_OTHER_RECORD: TrustSignalDescriptor = {
  tier: 'attention',
  label: 'Lifecycle event names another record',
  detail: 'A lifecycle event carried with this record names a different record, so it was set aside and does not change the status.',
};
/** A carried entry with no attestation in it names no record, so it is set aside. */
export const LIFECYCLE_ENTRY_WITHOUT_EVENT: TrustSignalDescriptor = {
  tier: 'attention',
  label: 'Lifecycle entry carries no event',
  detail: 'An entry in the lifecycle events carried with this record holds no event, so it was set aside and does not change the status.',
};
/** A reinstatement lifts only the withdrawal it names (spec §8.10.1). */
export const LIFECYCLE_REINSTATEMENT_UNMATCHED: TrustSignalDescriptor = {
  tier: 'attention',
  label: 'Reinstatement does not lift the withdrawal',
  detail: 'A reinstatement from the publisher does not name the latest withdrawal before it, or one of the two has a creation time that cannot be read, so it does not change the status.',
};
export const LIFECYCLE_ATTESTATION_SIGNER_MATCH_SIGNALS: Record<
  BiStateKey,
  TrustSignalDescriptor
> = {
  true: { tier: 'verified', label: 'Lifecycle event from the publisher' },
  false: {
    tier: 'normal',
    label: 'Lifecycle event from a different signer',
    detail:
      'A third party attested this transition; per the standard it is shown but does not change the status the publisher sets.',
  },
};
// verify-core's per-node authorization check (`checkAttestationNode`, spec
// §8.12.3; typedstandards#113 G0 D6 as corrected). Alarm is kept for an altered or
// forged node. For a lifecycle event, a third party's (`other_signer`) is calm, as
// LIFECYCLE_ATTESTATION_SIGNER_MATCH_SIGNALS reads it; one that names the
// publisher under a key not bound to the publisher is attention, and so is a
// claim-to-claim node that fails its rule. None of them moves the status.
export const ATTESTATION_AUTHORIZATION_SIGNALS: Record<
  AttestationAuthorizationStatus,
  TrustSignalDescriptor
> = {
  authorized: {
    tier: 'verified',
    label: 'Attestation authorized',
    detail: 'Its signing key is bound to the signer it names, and that signer meets the sub-type’s authorization rule.',
  },
  not_checked: {
    tier: 'normal',
    label: 'Authorization not checked',
    detail: 'The attested record’s signer was not available to check the rule against, or the sub-type has no rule checked here.',
  },
  other_signer: {
    tier: 'normal',
    label: 'Lifecycle event from a different signer',
    detail:
      'A third party attested this event; under the standard’s publisher-only rule it is shown but does not change the status the publisher sets.',
  },
  publisher_key_unbound: {
    tier: 'attention',
    label: 'Lifecycle event key not bound to the publisher',
    detail:
      'The event names the publisher, but its signing key is not bound to the publisher, so it does not change the status. A key the publisher rotated to reads the same way when it cannot be bound here.',
  },
  key_unbound: {
    tier: 'attention',
    label: 'Attestation key not bound to its signer',
    detail:
      'The signing key is not bound to the signer the attestation names: not derived from it, and not listed for it in a registry fetched from the signer’s declared address.',
  },
  binding_tier_off_ladder: {
    tier: 'attention',
    label: 'Attestation signer’s identity tier not recognized',
    detail: 'The signer’s binding tier is not one the standard’s identity ladder defines.',
  },
  unsigned: {
    tier: 'attention',
    label: 'Attestation unsigned',
    detail: 'The attestation carries no signature, so no signer can be bound to it.',
  },
  signature_invalid: {
    tier: 'alarm',
    label: 'Attestation signature does not verify',
    detail: 'The attestation claims a signature that does not validate — it may be forged.',
  },
  node_id_mismatch: {
    tier: 'alarm',
    label: 'Attestation has been altered',
    detail: 'The attestation does not hash to its recorded id — it may have been tampered with.',
  },
};

// A carried lifecycle event that lacks a payload field the standard requires of its
// sub-type (spec §8.12.1, §8.12.3; typedstandards#113, the P5 ruling on F1, as the
// owner corrected it at the P5-fix gate). It stays in the chain and does not change
// the status. Keyed by whose event it is:
//   - `names_publisher`: the event names the record's signer. Attention, not alarm,
//     since nothing about its integrity or signature failed; the verifier's #10 line
//     names the fields (`lifecycleMissingFieldSignal` in verify-flow.ts).
//   - `other_signer`: a third party's event. Normal, as any third-party event reads
//     (G0 D6 as corrected); the verifier adds no #10 line for it, so an incomplete
//     event attached under another name cannot raise the record's headline.
export const LIFECYCLE_ATTESTATION_MISSING_FIELD_SIGNALS: Record<
  'names_publisher' | 'other_signer',
  TrustSignalDescriptor
> = {
  names_publisher: {
    tier: 'attention',
    label: 'Lifecycle event lacks a required field',
    detail:
      'The event names the publisher but lacks a field the standard requires of its sub-type, so it does not change the status.',
  },
  other_signer: {
    tier: 'normal',
    label: 'Lifecycle event from a different signer lacks a required field',
    detail:
      'A third party’s event lacks a field the standard requires of its sub-type; like any third-party event, it does not change the status the publisher sets.',
  },
};

export const LIFECYCLE_ATTESTATION_TIMESTAMP_SIGNALS: Record<BiStateKey, TrustSignalDescriptor> = {
  true: { tier: 'verified', label: 'Lifecycle event timestamped' },
  false: {
    tier: 'normal',
    label: 'Lifecycle event not timestamped',
    detail: 'A supplementary check; its absence does not affect the transition.',
  },
};
export const LIFECYCLE_ATTESTATION_REKOR_SIGNALS: Record<BiStateKey, TrustSignalDescriptor> = {
  true: { tier: 'verified', label: 'Lifecycle event in a transparency log' },
  false: {
    tier: 'normal',
    label: 'Lifecycle event not in a transparency log',
    detail: 'A supplementary check; its absence does not affect the transition.',
  },
};

// --- #11 captureMethod LABEL (informational — NO tier) -------------------
//
// Check #11 is not a pass/fail signal: `metadata.captureMethod` is a
// signature-covered LABEL describing HOW the bytes were captured (spec §8.6 /
// §9.2 #11 — "signed ≠ verbatim"). It is rendered as a neutral informational
// label adjacent to the signature verdict (#111's job), never assigned a tier.
// These strings give each captureMethod value a plain-language reading (P9).
export const CAPTURE_METHOD_LABELS: Record<CaptureMethod, string> = {
  'chat-flow-stream': 'Captured from the live chat as the analysis was generated.',
  'claude-code-jsonl-readback': 'Reconstructed from the Claude Code session transcript.',
  'claude-code-self-report':
    'Summarized by the AI from its own session memory (deprecated capture method).',
  'script-run': 'Read into the package by a packaging program from files that already existed on disk.',
  'tool-emitted': 'Written into the package by the program that computed the content.',
};

/**
 * Resolve the plain-language capture-method reading rendered as a neutral label
 * beside the signature verdict (#111). Returns `null` when there is nothing to
 * show — a pre-ADR-0003 package with no captureMethod, or an unrecognized value
 * — so the consumer simply omits the line (no noise on legacy packages).
 *
 * `datHere` is a preserved special case (ADR-0004): the 2026-05-19 reframe moved
 * datHere out of captureMethod into a separate contentProfile column, but legacy
 * pre-reframe records may still carry it here. It is surfaced as a legacy value
 * with an ADR-0004 annotation, never treated as a real capture method.
 */
export function resolveCaptureMethodLabel(method: string | null | undefined): string | null {
  if (!method) return null;
  const known = Object.prototype.hasOwnProperty.call(CAPTURE_METHOD_LABELS, method)
    ? (CAPTURE_METHOD_LABELS as Record<string, string | undefined>)[method]
    : undefined;
  if (known) return known;
  if (method === 'datHere') {
    return 'Recorded with a legacy datHere capture method (pre-ADR-0004 reframe); the content profile now carries this distinction.';
  }
  return null;
}

// --- #12 type resolution -------------------------------------------------

export const TYPE_RESOLUTION_SIGNALS: Record<TypeResolutionStatus, TrustSignalDescriptor> = {
  ok: { tier: 'verified', label: 'Node type recognized' },
  implicit: {
    tier: 'normal',
    label: 'Node type inferred (earlier-format package)',
    detail: 'This package predates explicit type labeling; it is read as a standard analysis.',
  },
  unknown_type: {
    tier: 'attention',
    label: 'Unrecognized node type',
    detail: 'This package declares a type this verifier does not recognize. It is shown, not rejected.',
  },
};

// --- #14 signer identity ↔ registry cross-check --------------------------

export const SIGNER_IDENTITY_SIGNALS: Record<SignerIdentityCheckStatus, TrustSignalDescriptor> = {
  ok: {
    tier: 'verified',
    label: 'Signer identity matches the registry',
    detail:
      'The stated signer matches the identity the publisher’s trust registry records for the signing key.',
  },
  signer_identity_mismatch: {
    tier: 'alarm',
    label: 'Signer identity does not match the registry',
    detail:
      'The stated signer does not match the identity bound to the signing key — do not trust.',
  },
  no_signer: {
    tier: 'normal',
    label: 'No stated signer (earlier-format package)',
    detail:
      'This package predates identity binding; the signer is derived from the registry and the cross-check is skipped.',
  },
  no_registry_identity: {
    tier: 'normal',
    label: 'Registry has no identity for this key',
    detail: 'The registry entry for this key predates identity binding, so the cross-check is skipped.',
  },
  // Hub ADR-0030 §10: a derived match has its own row; `ok` ("matches the
  // registry") is never reported under a key-derived identifier.
  key_derived_match: {
    tier: 'normal',
    label: 'Signer identifier matches the signing key',
    detail:
      'The identifier is derived from the key that signed this package. This shows the same key signed anything else under this identifier, and nothing about who holds it.',
  },
  // Hub ADR-0030 §3: fatal.
  key_derived_mismatch: {
    tier: 'alarm',
    label: 'Signer identifier does not match the signing key',
    detail:
      'The stated signer’s identifier is not the one derived from the key that signed this package — do not trust.',
  },
};

/**
 * #14 `ok` when the identity it matched is recorded in a registry supplied with the
 * record — carried in it, or read from a URL that is not https: (#78). That registry
 * is the signer's own statement, so the match establishes nothing and reads like a
 * skipped cross-check. A mismatch against it still alarms: a supplied registry can
 * lower a reading, never raise one.
 */
export const SIGNER_IDENTITY_SUPPLIED_REGISTRY: TrustSignalDescriptor = {
  tier: 'normal',
  label: 'Signer identity matches a registry the record supplied',
  detail:
    'The stated signer matches the identity recorded for the signing key in a trust registry supplied with the record. That registry was not checked against the publisher’s domain, so the match does not establish who signed.',
};

// --- #15 captureMethod per-profile vocabulary conformance ----------------

export const CAPTURE_METHOD_VOCAB_SIGNALS: Record<
  CaptureMethodVocabStatus,
  TrustSignalDescriptor
> = {
  ok: { tier: 'verified', label: 'Capture method recognized for this profile' },
  // Spec §9.2 check #15: a value outside the profile's vocabulary rejects the record.
  captureMethod_unknown: {
    tier: 'alarm',
    label: 'Capture method not recognized for this profile',
    detail: 'The capture-method label is not in the vocabulary that this profile declares, and the standard rejects a record whose label is not.',
  },
  producerProfile_bundle_unresolved: {
    tier: 'normal',
    label: 'Producer profile not resolved',
    detail:
      'The producer profile could not be resolved, so its capture-method vocabulary was not checked. The label is preserved.',
  },
  no_capture_method: {
    tier: 'normal',
    label: 'No capture method (earlier-format package)',
    detail: 'This package predates capture-method labeling.',
  },
};

// --- #16 metadata.contentProfile (hub ADR-0029 §5) ------------------------
//
// Tiers exactly as ADR-0029 §5 sets them. No status is `alarm`: both labels are
// inside the signed bytes, so an unknown value is an unrecognized identifier and
// a contradiction is a producer error — neither is evidence of alteration.

export const CONTENT_PROFILE_SIGNALS: Record<ContentProfileStatus, TrustSignalDescriptor> = {
  ok: {
    tier: 'verified',
    label: 'Content profile recognized',
    detail: 'The content profile is a known value and agrees with the producer profile.',
  },
  // Load-bearing: the signed eval-run packages carry no contentProfile key. Calm.
  contentProfile_absent: {
    tier: 'normal',
    label: 'No content profile stated (read as default)',
    detail: 'This package carries no content-profile label, which the standard reads as “default”.',
  },
  contentProfile_unknown: {
    tier: 'attention',
    label: 'Unrecognized content profile',
    detail:
      'This package names a content profile this verifier does not recognize. The label is signature-covered, so this is an unrecognized value, not an alteration. It is shown, not rejected.',
  },
  contentProfile_inconsistent: {
    tier: 'attention',
    label: 'Content profile contradicts the producer profile',
    detail:
      'The content-profile label and the producer profile disagree, so this package is malformed. Both labels are signature-covered, so this is a producer error, not evidence of alteration; the envelope and signature checks are unaffected.',
  },
};

// --- #17 the content-profile system prompt (hub ADR-0038 §6) ---------------
//
// Whether a `datHere`-content-profile package carries `skillMetadata.skillText`,
// which §8.7.1 requirement 2 requires. No status is `alarm`: a package that does
// not carry the text is a producer omission, not evidence of alteration. The
// check reads presence only: it does not resolve a referenced file (#9 does)
// and cannot establish that the text is the prompt the model ran under.

export const SYSTEM_PROMPT_SIGNALS: Record<SystemPromptStatus, TrustSignalDescriptor> = {
  ok: {
    tier: 'verified',
    label: 'System prompt carried',
    detail:
      'This package declares the datHere content profile and carries the system prompt’s text, inline or as a referenced file (#9 checks a referenced file). This check does not establish that the text is the prompt the model ran under.',
  },
  skillText_absent: {
    tier: 'attention',
    label: 'System prompt not carried',
    detail:
      'This package declares the datHere content profile, which requires the system prompt’s text, and does not carry it. This is a producer omission, not evidence of alteration; the envelope, signature and notebook checks are unaffected.',
  },
  // Load-bearing: every package that does not declare datHere reads this. Calm.
  not_applicable: {
    tier: 'normal',
    label: 'No system prompt required',
    detail: 'This package does not declare the datHere content profile, so the standard does not require it to carry the system prompt’s text.',
  },
};

// --- notebookProvenance (honest execution label) -------------------------
//
// Not a verify-library status: `metadata.extensions["org.civicaitools.notebook"]
// .provenance` distinguishes a notebook executed in a signed sandbox from a
// skeleton that reproduces the steps without running them (per open-questions
// Q31). Both readings are honest and calm — neither is a failure. Both values
// are written by the reference producer: its executed pipeline stamps
// `'executed'`, and its skeleton notebook generator has stamped `'skeleton'`
// since civic-ai-tools-website#401. This site reads the value and writes
// neither. Canonical list kept here because the value is a notebook-author
// concept, not a verify.ts type.
export const NOTEBOOK_PROVENANCE_VALUES = ['executed', 'skeleton'] as const;
export type NotebookProvenance = (typeof NOTEBOOK_PROVENANCE_VALUES)[number];

export const NOTEBOOK_PROVENANCE_SIGNALS: Record<NotebookProvenance, TrustSignalDescriptor> = {
  executed: {
    tier: 'normal',
    label: 'Executed in a signed sandbox',
    detail:
      'The notebook was run end-to-end in a signed sandbox; its outputs are the executed results.',
  },
  // The label is in the reader's words, not the code path's (ruling D7 = B,
  // civic-ai-tools-website#434). "Skeleton" names the generator that writes the
  // notebook without running it, which a reader has no reason to know. The
  // VALUE `skeleton` is what a package carries and is unchanged; the label
  // reaches no signed byte. `notebook-provenance-copy.test.ts` pins the words.
  skeleton: {
    tier: 'normal',
    label: 'Analysis notebook (not executed)',
    detail:
      'The notebook reproduces the steps but was not executed; its outputs were not regenerated.',
  },
};

// --- Checks not emitted as discrete status fields today ------------------
//
// Spec check #13 (nodeId cross-check) is NOT surfaced by verify-core as a discrete
// status code — it returns `nodeId` only as a recomputed hash string. Its tier is
// RESERVED in the design note (a mismatch → Alarm) but intentionally has no runtime
// map here. When #13 gains a discrete status, add its map here. Check #6 was reserved
// beside it until verify-core reported it (sprint #98 P1); its map is
// `SIGNING_KEY_ID_SIGNALS` above.
