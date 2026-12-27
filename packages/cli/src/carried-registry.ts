// The trust registry a file carries (`trustRegistry`, spec §8.8.1), read for checks #5
// and #14 (spec §8.3.3, §9.2) and only to refuse a record. The registry is part of the
// file being checked, so it can say that a key must not be trusted, or belongs to another
// identity, and it can never vouch for a key. What it says that refuses nothing is stated
// in `notes`, which `verify` prints on stderr; the readings are then those of a view that
// carries no registry.
//
// It refuses:
//   - a signing key listed as `revoked`, whatever the date (§8.3.3);
//   - a signing key listed as `deprecated` when the record's own signed `createdAt` is
//     after `deprecatedAt`: it was signed after its creation. With no such proof the
//     specification does not say which time decides, and the record is not refused;
//   - an identity other than the record's `signer.identifier` (check #14): in an entry for
//     the signing key, or, when no entry has that key and the identifier is not a did:key,
//     in the entries for the key id, which is what check #14 looks up.
// A status §8.3.3 does not define is not used.

import {
  checkSignerIdentity,
  isKeyDerivedIdentifier,
  validateRegistry,
  verifyKeyTrust,
  type KeyTrustResult,
  type SignerIdentityCheck,
  type TrustRegistryKey,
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

/** One entry for the signing key: the refusal it makes, if any, and what to say of it. */
function readEntry(entry: TrustRegistryKey, record: CarriedRegistryRecord): { refusal?: KeyTrustResult; note: string } {
  const status: unknown = entry.status;
  const trust = () =>
    verifyKeyTrust(entry.publicKey, entry.kid, record.timestampedAt === undefined ? undefined : Math.floor(record.timestampedAt / 1000), { keys: [entry] });
  if (status === 'revoked') {
    return { refusal: trust(), note: `${REGISTRY} lists the signing key as revoked, so the record is refused` };
  }
  if (status === 'deprecated') {
    const metadata = record.package['metadata'];
    const createdAt = isObject(metadata) ? metadata['createdAt'] : undefined;
    const refusal = trust();
    if (refusal.status === 'deprecated_invalid' && timeOf(createdAt) > timeOf(entry.deprecatedAt)) {
      return {
        refusal,
        note: `${REGISTRY} lists the signing key as deprecated since ${String(entry.deprecatedAt)}, and the record says it was created after that, at ${String(createdAt)}, so the record is refused`,
      };
    }
    return {
      note: `${REGISTRY} lists the signing key as deprecated. Nothing here shows that the record was signed after that, so the record is not refused, and the key is not vouched for`,
    };
  }
  if (status === 'active') {
    return { note: `${REGISTRY} lists the signing key as active. A registry carried in the file cannot vouch for a key, so this adds nothing` };
  }
  const given = status === undefined ? 'no status' : `the status ${JSON.stringify(status)}`;
  return { note: `${REGISTRY} gives the signing key ${given}, which the specification does not define, so it is not used` };
}

export function readCarriedRegistry(carried: unknown, record: CarriedRegistryRecord): CarriedRegistryReading {
  const registry = validateRegistry(carried);
  if (!registry) return { notes: [`${REGISTRY} is not a list of keys, so it is not used`] };
  const { kid, publicKey } = record.signature;
  if (!kid) return { notes: [`the signature names no key id, so ${REGISTRY} is not used`] };

  const sameKid = registry.keys.filter((k) => k.kid === kid);
  const listed = sameKid.filter((k) => k.publicKey === publicKey);
  const readings = listed.map((entry) => readEntry(entry, record));
  const notes = readings.map((r) => r.note);
  if (sameKid.length === 0) {
    notes.push(`${REGISTRY} does not list the signing key`);
  } else if (listed.length === 0) {
    notes.push(`${REGISTRY} lists the key id ${JSON.stringify(kid)} with a different public key, so its status is not used`);
  }
  const refusals = readings.flatMap((r) => r.refusal ?? []);
  const keyTrust = refusals.find((r) => r.status === 'revoked') ?? refusals[0];

  const signer = record.package['signer'];
  const derived = isObject(signer) && isKeyDerivedIdentifier(signer['identifier']);
  const compared = (listed.length > 0 || derived ? listed : sameKid).map((k) => checkSignerIdentity(record.package, kid, { keys: [k] }, publicKey));
  const mismatch = compared.find((c) => c.status === 'signer_identity_mismatch');
  // Several entries for the key id, none with the signing key: one that records the
  // claimed identity leaves the lookup unsettled, and the record is not refused.
  const refused = mismatch !== undefined && (listed.length > 0 || !compared.some((c) => c.status === 'ok'));
  if (refused) {
    notes.push(
      `${REGISTRY} records the identity ${JSON.stringify(mismatch.registered)} for the signing key's id, and the record claims ${JSON.stringify(mismatch.claimed)}, so the record is refused`,
    );
  }
  return { ...(keyTrust ? { keyTrust } : {}), ...(refused ? { signerIdentity: mismatch } : {}), notes: [...new Set(notes)] };
}
