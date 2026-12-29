// Shared test cases (no tests of its own): records whose package names no signer, and
// the lifecycle status specification §8.10.1 gives each. verify-core's own tests read
// them, and so do the tests of the site, the CLI and host-core, which load this file at
// run time by path, so that one set of cases holds all four to one rule. It is named
// *.test.ts so the build config leaves it out of dist/ and tsconfig.test.json
// type-checks it with Node's types.
//
// No fixture: every record, attestation and key document is made here, and signed with
// a fixed seed that signs nothing else.

import { ed25519, ed25519ph } from '@noble/curves/ed25519.js';
import { ED25519_SPKI_PREFIX, computeEnvelopeHash, deriveKeyDerivedIdentifier } from './index.ts';

type Json = Record<string, unknown>;

export interface Signature {
  signature: string;
  publicKey: string;
  algorithm: string;
  kid?: string;
}

export interface NoSignerCase {
  id: string;
  what: string;
  record: { package: Json; packageHash: string; signature: Signature };
  /** The one attestation the record carries. */
  carried: { node: Json; nodeId: string; signature: Signature };
  /** A key document, to be given as fetched from its declared URL, or as carried. */
  document: { keys: Json[] };
  /** The status with no key document, and with one that came in the bundle. */
  status: string;
  /** The status with the document fetched from its declared URL. */
  declaredStatus: string;
  /** What `checkAttestationNode` reads for the attestation, with no key document. */
  reading: string;
}

const b64 = (bytes: Uint8Array): string => Buffer.from(bytes).toString('base64');

export interface CaseKey {
  publicKey: string;
  did: string;
  sign(hash: string, kid?: string): Signature;
}

function keyOf(fill: number): CaseKey {
  const seed: Uint8Array = new Uint8Array(32).fill(fill);
  const publicKey = b64(Uint8Array.from([...ED25519_SPKI_PREFIX, ...ed25519.getPublicKey(seed)]));
  return {
    publicKey,
    did: deriveKeyDerivedIdentifier(publicKey),
    sign: (hash, kid) => ({
      signature: b64(ed25519ph.sign(new TextEncoder().encode(hash), seed)),
      publicKey,
      algorithm: 'Ed25519ph',
      ...(kid !== undefined ? { kid } : {}),
    }),
  };
}

/** The key that signs every record below. */
export const RECORD_KEY = keyOf(31);
/** A key that signs no record below. */
export const OTHER_KEY = keyOf(32);
export const RECORD_KID = 'example:record-key';
export const OTHER_KID = 'example:other-key';
const P = 'platform:example-publisher';
const Q = 'platform:another-publisher';

/** The package of every record below: it has no `signer`. */
export const NO_SIGNER_PACKAGE: Json = {
  type: 'content/analysis/v1',
  metadata: { createdAt: '2026-09-01T00:00:00.000Z', captureMethod: null },
  output: 'A note.',
};
export const PACKAGE_HASH = computeEnvelopeHash(NO_SIGNER_PACKAGE);

/** An attestation on the record, naming `identifier`, signed by `key`. */
export function attest(key: CaseKey, identifier: string, kid: string | undefined, type = 'attestation/withdraws/v1', payload: Json = { reason: 'a stated reason' }) {
  const node: Json = {
    type,
    targetNodeId: PACKAGE_HASH,
    signer: { bindingTier: identifier.startsWith('did:key:') ? 'pseudonymous' : 'platform', identifier, displayName: 'Example' },
    metadata: { createdAt: '2026-09-02T00:00:00.000Z' },
    ...payload,
  };
  const nodeId = computeEnvelopeHash(node);
  return { node, nodeId, signature: key.sign(nodeId, kid) };
}

const entry = (key: CaseKey, kid: string, identifier?: string, status = 'active'): Json => ({
  kid,
  publicKey: key.publicKey,
  status,
  activatedAt: '2026-01-01T00:00:00.000Z',
  deprecatedAt: null,
  revokedAt: null,
  ...(identifier !== undefined ? { signerIdentity: { bindingTier: 'platform', identifier, displayName: 'Example' } } : {}),
});

const record = (signature: Signature = RECORD_KEY.sign(PACKAGE_HASH, RECORD_KID)) => ({ package: NO_SIGNER_PACKAGE, packageHash: PACKAGE_HASH, signature });
const byRecordKey = attest(RECORD_KEY, P, RECORD_KID);

export const NO_SIGNER_CASES: readonly NoSignerCase[] = [
  {
    id: '1',
    what: 'the record\'s key signs; the document lists that key under the name the attestation gives',
    record: record(),
    carried: byRecordKey,
    document: { keys: [entry(RECORD_KEY, RECORD_KID, P)] },
    status: 'withdrawn',
    declaredStatus: 'withdrawn',
    reading: 'authorized',
  },
  {
    id: '2',
    what: 'the record\'s key signs; the document lists that key under another name',
    record: record(),
    carried: byRecordKey,
    document: { keys: [entry(RECORD_KEY, RECORD_KID, Q)] },
    status: 'withdrawn',
    declaredStatus: 'active',
    reading: 'authorized',
  },
  {
    id: '3',
    what: 'another key signs under its own did:key; the document gives the record\'s key that did:key',
    record: record(),
    carried: attest(OTHER_KEY, OTHER_KEY.did, undefined),
    document: { keys: [entry(RECORD_KEY, RECORD_KID, OTHER_KEY.did)] },
    status: 'active',
    declaredStatus: 'active',
    reading: 'other_signer',
  },
  {
    id: '3b',
    what: 'the record\'s key signs under its own did:key; the document gives it that did:key',
    record: record(),
    carried: attest(RECORD_KEY, RECORD_KEY.did, undefined),
    document: { keys: [entry(RECORD_KEY, RECORD_KID, RECORD_KEY.did)] },
    status: 'withdrawn',
    declaredStatus: 'withdrawn',
    reading: 'authorized',
  },
  {
    id: '4',
    what: 'a key the document does not list signs, under the name it lists the record\'s key under',
    record: record(),
    carried: attest(OTHER_KEY, P, OTHER_KID),
    document: { keys: [entry(RECORD_KEY, RECORD_KID, P)] },
    status: 'active',
    declaredStatus: 'active',
    reading: 'other_signer',
  },
  {
    id: '5',
    what: 'another key signs; the document lists both keys under one name',
    record: record(),
    carried: attest(OTHER_KEY, P, OTHER_KID),
    document: { keys: [entry(RECORD_KEY, RECORD_KID, P), entry(OTHER_KEY, OTHER_KID, P)] },
    status: 'active',
    declaredStatus: 'withdrawn',
    reading: 'other_signer',
  },
  {
    id: '6',
    what: 'the record\'s key signs; its entry records no identity',
    record: record(),
    carried: byRecordKey,
    document: { keys: [entry(RECORD_KEY, RECORD_KID)] },
    status: 'withdrawn',
    declaredStatus: 'withdrawn',
    reading: 'authorized',
  },
  {
    id: '7',
    what: 'the record\'s key signs; the document does not list it',
    record: record(),
    carried: byRecordKey,
    document: { keys: [entry(OTHER_KEY, OTHER_KID, P)] },
    status: 'withdrawn',
    declaredStatus: 'withdrawn',
    reading: 'authorized',
  },
  {
    id: '8',
    what: 'the record\'s key signs; two equal entries list it under two names',
    record: record(),
    carried: byRecordKey,
    document: { keys: [entry(RECORD_KEY, RECORD_KID, P), entry(RECORD_KEY, RECORD_KID, Q)] },
    status: 'withdrawn',
    declaredStatus: 'withdrawn',
    reading: 'authorized',
  },
  {
    id: '9',
    what: 'the record\'s own signature does not verify; the document names the key',
    record: record(RECORD_KEY.sign('0'.repeat(64), RECORD_KID)),
    carried: byRecordKey,
    document: { keys: [entry(RECORD_KEY, RECORD_KID, P)] },
    status: 'active',
    declaredStatus: 'withdrawn',
    reading: 'not_checked',
  },
  {
    id: '10',
    what: 'the record\'s key signs; its entry is revoked',
    record: record(),
    carried: byRecordKey,
    document: { keys: [entry(RECORD_KEY, RECORD_KID, P, 'revoked')] },
    status: 'withdrawn',
    declaredStatus: 'withdrawn',
    reading: 'authorized',
  },
  {
    id: '12',
    what: 'the record\'s key signs; the record\'s signature has no kid, so its key alone finds the entry',
    record: record(RECORD_KEY.sign(PACKAGE_HASH)),
    carried: byRecordKey,
    document: { keys: [entry(RECORD_KEY, RECORD_KID, P)] },
    status: 'withdrawn',
    declaredStatus: 'withdrawn',
    reading: 'authorized',
  },
];
