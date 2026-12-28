// Check #5 for one envelope (spec §8.3.3, §9.2) — browser-safe. The one place that
// puts the lookup, the envelope with no `kid` and the key-derived signer together, so
// `verifyRecord` and a caller that re-reads the check against another key document
// cannot differ.

import { envelopeKid } from './absent.ts';
import {
  legacyEmbeddedKeyTrust,
  keyTrustAt,
  type KeyTrustResult,
  type TrustRegistry,
  type TrustRegistryProvenance,
} from './trust-registry.ts';
import { SELF_CERTIFYING_TIER, compareKeyDerivedIdentifier, keyDerivedKeyTrust } from './self-certifying.ts';

export interface KeyTrustInput {
  /** The package, or null when its content is not at hand. */
  package: Record<string, unknown> | null;
  /** The envelope's base64 SPKI key. */
  publicKey: string;
  /** The envelope's `kid`, when it has one. */
  kid?: string;
  /** The package's proved time (`provedTimeOf`), in milliseconds since epoch. */
  signedBefore?: number;
  /** The key document, when the verifier holds one. */
  registry?: TrustRegistry;
  /** Where the document came from. Read only for a key-derived signer. */
  registryProvenance?: TrustRegistryProvenance;
}

/** Whether a package has the v0.1 form: a `contentHash` that is a JSON object (§8.2). */
const isV01 = (pkg: Record<string, unknown>): boolean => {
  const hash = pkg['contentHash'];
  return typeof hash === 'object' && hash !== null && !Array.isArray(hash);
};

/**
 * Check #5: what the key document says of the envelope's key.
 *
 *   - An envelope with a `kid` is looked up by `kid` and key (`verifyKeyTrust`).
 *   - An envelope with no `kid` is looked up by the key alone. When no entry lists it,
 *     or there is no document, a pre-v0.1 package reads `legacy_embedded`, and so does a
 *     package that is not at hand, whose form is not known.
 *   - A signer whose identifier is derived from its key is looked up in the same way, and
 *     hub ADR-0030 §4 says which answers count (`keyDerivedKeyTrust`). When none does, a
 *     match at `pseudonymous` reads `self_certified`. Any other reads what the envelope
 *     gives with no document: `legacy_embedded` for a pre-v0.1 package with no `kid`,
 *     `registry_unavailable` otherwise.
 */
export function evaluateKeyTrust(input: KeyTrustInput): KeyTrustResult {
  const { package: pkg, publicKey, signedBefore, registry, registryProvenance } = input;
  const kid = envelopeKid(input.kid);
  const signer = pkg ? pkg['signer'] : undefined;
  const keyDerived = compareKeyDerivedIdentifier(signer, publicKey);
  const trust = keyTrustAt(publicKey, kid, signedBefore, registry);
  const predatesRegistry = kid === undefined && !(pkg && isV01(pkg));

  if (keyDerived) {
    const selfCertified = keyDerived.match && (signer as { bindingTier?: unknown }).bindingTier === SELF_CERTIFYING_TIER;
    // `kid` is the envelope's. The one in an entry found by the key is not reported here.
    const named = kid !== undefined ? { kid } : {};
    const envelopeAlone: KeyTrustResult = selfCertified
      ? { status: 'self_certified', verified: false, ...named }
      : predatesRegistry
        ? legacyEmbeddedKeyTrust()
        : { status: 'registry_unavailable', verified: false, ...named };
    return keyDerivedKeyTrust(trust, registryProvenance, envelopeAlone);
  }

  const notListed = trust.status === 'unknown_key' || trust.status === 'registry_unavailable';
  return predatesRegistry && notListed ? legacyEmbeddedKeyTrust() : trust;
}
