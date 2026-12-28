// The trust registry a file carries (`trustRegistry`, spec §8.8.1), read for checks #5
// and #14 (spec §8.3.3, §9.2) and only to refuse a record. The registry is part of the
// file being checked, so it can say that a key must not be trusted, or belongs to another
// identity, and it can never vouch for a key. What it says that refuses nothing is stated
// in `notes`, which `verify` prints on stderr; the readings are then those of a view that
// carries no registry.
//
// It refuses, with the lookup and the statuses of §8.3.3:
//   - a signing key it does not list, unless the signer's identifier is derived from the
//     key, or the signature names no key id and the record is a pre-v0.1 one;
//   - a signing key listed as `revoked`, whatever the date, or with a status §8.3.3 does
//     not define;
//   - a signing key listed as `deprecated`, unless a proved time, a verified timestamp's
//     or the log's, is earlier than `deprecatedAt`. `metadata.createdAt` is never one;
//   - an identity, in the entry for the signing key, other than the record's
//     `signer.identifier` (check #14).

import {
  checkSignerIdentity,
  decidingEntries,
  evaluateKeyTrust,
  validateRegistry,
  type KeyTrustResult,
  type SignerIdentityCheck,
} from '@typedstandards/verify-core';
import type { JsonObject } from './input.ts';

export interface CarriedRegistryReading {
  /** Check #5's result, when the registry refuses the key. */
  keyTrust?: KeyTrustResult;
  /** Check #14's result, when the registry names another identity. */
  signerIdentity?: SignerIdentityCheck;
  /** What the registry says and what it does to the verdict, in plain words. */
  notes: string[];
}

export interface CarriedRegistryRecord {
  package: JsonObject;
  signature: { publicKey: string; kid?: string };
  /** The record's proved time (`provedTimeOf`), in milliseconds, when it has one. */
  signedBefore?: number | undefined;
}

const REGISTRY = 'the trust registry in the file';

export function readCarriedRegistry(carried: unknown, record: CarriedRegistryRecord): CarriedRegistryReading {
  const registry = validateRegistry(carried);
  if (!registry) return { notes: [`${REGISTRY} is not a list of keys, so it is not used`] };
  const { publicKey } = record.signature;
  // `checkSignature` admits a string or null: null and "" say the envelope has no kid.
  const kid = record.signature.kid || undefined;

  const trust = evaluateKeyTrust({
    package: record.package,
    publicKey,
    ...(kid !== undefined ? { kid } : {}),
    ...(record.signedBefore !== undefined ? { signedBefore: record.signedBefore } : {}),
    registry,
    registryProvenance: 'bundle',
  });
  const entry = decidingEntries(registry, publicKey, kid)[0];
  const notes: string[] = [];
  let keyTrust: KeyTrustResult | undefined;

  if (trust.status === 'unknown_key') {
    keyTrust = trust;
    notes.push(`${REGISTRY} does not list the signing key, so the record is refused`);
  } else if (trust.status === 'revoked') {
    keyTrust = trust;
    notes.push(`${REGISTRY} lists the signing key as revoked, so the record is refused`);
  } else if (trust.status === 'unknown_status') {
    keyTrust = trust;
    const status: unknown = entry?.status;
    const given = status === undefined ? 'no status' : `the status ${JSON.stringify(status)}`;
    notes.push(`${REGISTRY} gives the signing key ${given}, which the specification does not define, so the record is refused`);
  } else if (trust.status === 'deprecated_invalid') {
    keyTrust = trust;
    const since = typeof entry?.deprecatedAt === 'string' ? ` since ${entry.deprecatedAt}` : '';
    notes.push(`${REGISTRY} lists the signing key as deprecated${since}, and no proved time shows that the record was signed before that, so the record is refused`);
  } else if (!entry) {
    notes.push(`${REGISTRY} does not list the signing key`);
  } else {
    const signedBefore = entry.status === 'deprecated' ? ` since ${String(entry.deprecatedAt)}, and the record was signed before that` : '';
    notes.push(`${REGISTRY} lists the signing key as ${entry.status}${signedBefore}. A registry carried in the file cannot vouch for a key, so this adds nothing`);
  }

  const identity = checkSignerIdentity(record.package, kid, registry, publicKey);
  const refused = identity.status === 'signer_identity_mismatch';
  if (refused) {
    notes.push(
      `${REGISTRY} records the identity ${JSON.stringify(identity.registered)} for the signing key, and the record claims ${JSON.stringify(identity.claimed)}, so the record is refused`,
    );
  }
  return { ...(keyTrust ? { keyTrust } : {}), ...(refused ? { signerIdentity: identity } : {}), notes };
}
