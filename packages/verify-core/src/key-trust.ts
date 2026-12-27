// Check #5 for one envelope (spec §8.3.3, §9.2) — browser-safe. The one place that
// puts the lookup, the envelope with no `kid` and the key-derived signer together, so
// `verifyRecord` and a caller that re-reads the check against another key document
// cannot differ.

import {
  legacyEmbeddedKeyTrust,
  verifyKeyTrust,
  type KeyTrustResult,
  type TrustRegistry,
  type TrustRegistryProvenance,
} from './trust-registry.ts';
import { applyKeyDerivedRegistryRule, applySelfCertifiedKeyTrust, compareKeyDerivedIdentifier } from './self-certifying.ts';

export interface KeyTrustInput {
  /** The package, or null when its content is not at hand. */
  package: Record<string, unknown> | null;
  /** The envelope's base64 SPKI key. */
  publicKey: string;
  /** The envelope's `kid`, when it has one. */
  kid?: string;
  /** The earliest proven time the package was already signed, in seconds since epoch. */
  signedBeforeTime?: number;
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
 *   - A signer whose identifier is derived from its key follows hub ADR-0030 §4, and with
 *     no `kid` is not looked up.
 */
export function evaluateKeyTrust(input: KeyTrustInput): KeyTrustResult {
  const { package: pkg, publicKey, signedBeforeTime, registry, registryProvenance } = input;
  const kid = input.kid || undefined;
  const signer = pkg ? pkg['signer'] : undefined;
  const keyDerived = compareKeyDerivedIdentifier(signer, publicKey);

  if (keyDerived) {
    const base = kid !== undefined ? verifyKeyTrust(publicKey, kid, signedBeforeTime, registry) : legacyEmbeddedKeyTrust();
    return keyDerived.match
      ? applySelfCertifiedKeyTrust(base, (signer as { bindingTier?: unknown }).bindingTier, registryProvenance)
      : applyKeyDerivedRegistryRule(base, registryProvenance);
  }

  const trust = verifyKeyTrust(publicKey, kid, signedBeforeTime, registry);
  const notListed = trust.status === 'unknown_key' || trust.status === 'registry_unavailable';
  return kid === undefined && notListed && !(pkg && isV01(pkg)) ? legacyEmbeddedKeyTrust() : trust;
}
