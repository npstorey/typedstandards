// Ed25519 signature verification (spec §9.2 check #2, §8.3.1) — browser-safe.
//
// Factored from the server `verify.ts`. Two Node dependencies were swapped out:
//   - `crypto.createPublicKey(spki)→JWK→raw` for the raw key bytes → a fixed
//     SPKI-prefix check + a 32-byte tail slice (see `extractRawPublicKey`).
//   - `crypto.createHash('sha512')` for the Rekor prehash → `@noble/hashes`.
// The Ed25519 / Ed25519ph verify itself (`@noble/curves`) was already pure and is
// reused as-is, INCLUDING the #111 algorithm dispatch.

import { ed25519, ed25519ph } from '@noble/curves/ed25519.js';
import { base64ToBytes, sha512Hex, utf8ToBytes } from './primitives.ts';

/**
 * The fixed 12-byte prefix of an Ed25519 public key in SPKI DER (SEQUENCE →
 * AlgorithmIdentifier{ OID 1.3.101.112 } → BIT STRING, 0 unused bits); the
 * full 44-byte structure is this prefix followed by the 32-byte raw key.
 * Asserting the prefix + length before slicing the tail makes a malformed key
 * throw rather than yield 32 arbitrary bytes — matching the old JWK path,
 * which threw on a bad key. Exported (typedstandards#36) so producers
 * assembling SPKI DER — `@typedstandards/produce-core`'s
 * `derivePublicKeySpki` — build from the same bytes this module asserts.
 */
export const ED25519_SPKI_PREFIX = Uint8Array.from([
  0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
]);
const ED25519_SPKI_LENGTH = 44;

const SIGNATURE_LENGTH = 64;

/**
 * Decode base64 in the form of RFC 4648 §4 (specification §8.3.1): the standard
 * alphabet, `=` padding, and nothing else, so no white space or line break. Null when
 * the value is not a string in that form. The spare bits of the last character are not
 * read: they change no decoded byte, and RFC 4648 §3.5 leaves them to the decoder.
 * `base64ToBytes`, which other fields use, also reads unpadded and spaced text.
 */
function decodeStrictBase64(value: unknown): Uint8Array | null {
  if (typeof value !== 'string' || value.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(value)) return null;
  return base64ToBytes(value);
}

/**
 * Extract the raw 32-byte Ed25519 public key from a base64 SPKI DER encoding.
 * Browser-safe replacement for Node's `crypto.createPublicKey(...).export({jwk})`:
 * the SPKI structure is fixed for Ed25519, so the raw key is the trailing 32
 * bytes once the standard prefix is confirmed. A `verify-core` SPKI-extraction
 * fixture test asserts this returns the identical bytes the old JWK path did.
 * Throws on a value that is not the RFC 4648 §4 base64 of those 44 bytes
 * (specification §8.3.1).
 */
export function extractRawPublicKey(publicKeyB64Der: string): Uint8Array {
  const der = decodeStrictBase64(publicKeyB64Der);
  if (der === null) {
    throw new Error('Unexpected Ed25519 public key encoding; expected padded standard base64 (RFC 4648 §4)');
  }
  if (der.length !== ED25519_SPKI_LENGTH) {
    throw new Error(
      `Unexpected Ed25519 SPKI length ${der.length}; expected ${ED25519_SPKI_LENGTH}`,
    );
  }
  for (let i = 0; i < ED25519_SPKI_PREFIX.length; i++) {
    if (der[i] !== ED25519_SPKI_PREFIX[i]) {
      throw new Error('Unexpected Ed25519 SPKI prefix; not a bare Ed25519 public key');
    }
  }
  return der.slice(ED25519_SPKI_LENGTH - 32);
}

/** Whether two base64 SPKI values name the same Ed25519 key, whatever the spelling.
 *  False when either is not one. */
export function samePublicKey(a: string, b: string): boolean {
  try {
    const [x, y] = [extractRawPublicKey(a), extractRawPublicKey(b)];
    return x.every((byte, i) => byte === y[i]);
  } catch {
    return false;
  }
}

/** Why a signature fails check #2 (specification §8.3.1). */
export const SIGNATURE_FAIL_REASONS = [
  /** `algorithm` is present and is neither `Ed25519ph` nor `Ed25519`. */
  'unsupported_algorithm',
  /** `signature` is not the RFC 4648 §4 base64 of 64 bytes. */
  'signature_malformed',
  /** `publicKey` is not the RFC 4648 §4 base64 of an Ed25519 key's 44-byte DER. */
  'public_key_malformed',
  /** Both are well formed, and the signature does not verify. */
  'signature_mismatch',
] as const;
export type SignatureFailReason = (typeof SIGNATURE_FAIL_REASONS)[number];

export interface SignatureVerdict {
  valid: boolean;
  /** Present when `valid` is false. */
  reason?: SignatureFailReason;
}

/**
 * Check #2: verify a signature over the package hash, and say why when it fails.
 *
 * The signed message is the UTF-8 bytes of the package hex hash — the same
 * convention used by `signPackage` in `signing.ts`. The signature is verified
 * under the algorithm it was actually created with (`algorithm`), and no other is
 * tried:
 *   - `Ed25519ph` — the current scheme (SHA-512 prehash, matching what Rekor
 *     validates). The default when no label is given (`undefined`).
 *   - `Ed25519`  — plain Ed25519, used by pre-switch legacy packages whose
 *     stored signature is labeled `'Ed25519'` (these carry no kid and predate
 *     the Ed25519→Ed25519ph migration).
 *   - any other value, `null`, the empty string and another letter case included,
 *     is `unsupported_algorithm`.
 *
 * Dispatching on the stored label (the #111 fix, commit aa784d3) fixes a false
 * negative where a valid plain-Ed25519 signature was checked with Ed25519ph and
 * read as invalid.
 */
export function evaluateSignature(
  packageHash: string,
  signatureB64: string,
  publicKeyB64: string,
  algorithm?: string,
): SignatureVerdict {
  if (algorithm !== undefined && algorithm !== 'Ed25519ph' && algorithm !== 'Ed25519') {
    return { valid: false, reason: 'unsupported_algorithm' };
  }
  const sigBytes = decodeStrictBase64(signatureB64);
  if (sigBytes?.length !== SIGNATURE_LENGTH) return { valid: false, reason: 'signature_malformed' };
  let pubBytes: Uint8Array;
  try {
    pubBytes = extractRawPublicKey(publicKeyB64);
  } catch {
    return { valid: false, reason: 'public_key_malformed' };
  }
  try {
    const verifier = algorithm === 'Ed25519' ? ed25519 : ed25519ph;
    if (verifier.verify(sigBytes, utf8ToBytes(packageHash), pubBytes)) return { valid: true };
  } catch (err) {
    console.error('[verify] Signature verification error:', err);
  }
  return { valid: false, reason: 'signature_mismatch' };
}

/** `evaluateSignature`'s verdict alone. */
export function verifySignature(
  packageHash: string,
  signatureB64: string,
  publicKeyB64: string,
  algorithm?: string,
): boolean {
  return evaluateSignature(packageHash, signatureB64, publicKeyB64, algorithm).valid;
}

/**
 * Derive the hex value that Rekor stores in `spec.data.hash.value` for a given
 * package. Rekor's hashedrekord Ed25519ph verifier treats this as the SHA-512
 * prehash of the signed message, so we mirror that: SHA-512 over the UTF-8 bytes
 * of the hex package hash. The raw SHA-256 `packageHash` does NOT match what
 * Rekor stores. Re-exported by the server `signing.ts` so producer and verifier
 * compute one value.
 */
export function rekorHashForPackage(packageHash: string): string {
  return sha512Hex(utf8ToBytes(packageHash));
}
