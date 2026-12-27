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
//   - a signing key listed as `deprecated` when the record's own signed `createdAt` is
//     after `deprecatedAt`: it was signed after its creation. With no such proof the
//     specification does not say which time decides, and the record is not refused;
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
import { isObject, type JsonObject } from './input.ts';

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
  /** The verified RFC 3161 token's time, in milliseconds, when the view carries one. */
  timestampedAt?: number;
}

const REGISTRY = 'the trust registry in the file';

// An ISO 8601 time that names its offset, so it reads the same on every machine.
const ANCHORED_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:\d{2})$/;
const timeOf = (value: unknown): number => (typeof value === 'string' && ANCHORED_TIME.test(value) ? Date.parse(value) : NaN);

export function readCarriedRegistry(carried: unknown, record: CarriedRegistryRecord): CarriedRegistryReading {
  const registry = validateRegistry(carried);
  if (!registry) return { notes: [`${REGISTRY} is not a list of keys, so it is not used`] };
  const { publicKey } = record.signature;
  const kid = record.signature.kid || undefined;

  const trust = evaluateKeyTrust({
    package: record.package,
    publicKey,
    ...(kid !== undefined ? { kid } : {}),
    ...(record.timestampedAt !== undefined ? { signedBeforeTime: Math.floor(record.timestampedAt / 1000) } : {}),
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
  } else if (!entry) {
    notes.push(`${REGISTRY} does not list the signing key`);
  } else if (entry.status === 'deprecated') {
    const metadata = record.package['metadata'];
    const createdAt = isObject(metadata) ? metadata['createdAt'] : undefined;
    if (trust.status === 'deprecated_invalid' && timeOf(createdAt) > timeOf(entry.deprecatedAt)) {
      keyTrust = trust;
      notes.push(
        `${REGISTRY} lists the signing key as deprecated since ${String(entry.deprecatedAt)}, and the record says it was created after that, at ${String(createdAt)}, so the record is refused`,
      );
    } else {
      notes.push(
        `${REGISTRY} lists the signing key as deprecated. Nothing here shows that the record was signed after that, so the record is not refused, and the key is not vouched for`,
      );
    }
  } else {
    notes.push(`${REGISTRY} lists the signing key as ${entry.status}. A registry carried in the file cannot vouch for a key, so this adds nothing`);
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
