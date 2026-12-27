// Canonicalization + hashing core (spec §8.2, §8.3.1, §12.3) — browser-safe.
//
// Factored from the server `src/lib/evidence/canonicalization.ts` (WS2) with one
// change: the SHA-256 backend is `@noble/hashes` instead of `node:crypto`, so the
// same code hashes in the browser. The `canonicalize` (RFC 8785 JCS) reference
// implementation was already pure and is reused verbatim. The server module now
// re-exports everything here, so producer and verifier — across both runtimes —
// remain on a single implementation; a package re-verifies to the exact hash it
// was published under regardless of where the check runs.
//
// The §8.2 detection rule routes each package to its chain: a package whose
// `contentHash` is a multihash object is a v0.1 package on the JCS chain;
// absence marks a pre-v0.1 package on the legacy `JSON.stringify` chain.

import canonicalize from 'canonicalize';
import { sha256Hex } from './primitives.ts';

// Content-canonicalization rule URIs (spec §8.2, §12.3). Identifiers, not fetch
// targets — verifiers resolve them via the local registry below.
export const LEGACY_JSON_CANONICALIZATION =
  'https://typedstandards.org/canonicalization/legacy-json/v1';
export const DATHERE_AG_JUPYTER_CANONICALIZATION =
  'https://typedstandards.org/canonicalization/dathere-ag-jupyter/v1';
/** hub ADR-0029 §4: the SHA-256 of the bytes of the package's `output`, with no
 *  normalization — the digest `sha256sum` prints for the file. */
export const RAW_BYTES_CANONICALIZATION =
  'https://typedstandards.org/canonicalization/raw-bytes/v1';

/** Canonicalization-rule URIs this implementation knows how to apply. An
 *  unknown URI fails verify check #3 (`unknown_canonicalization_rule`). */
export const KNOWN_CANONICALIZATION_RULES: readonly string[] = [
  LEGACY_JSON_CANONICALIZATION,
  DATHERE_AG_JUPYTER_CANONICALIZATION,
  RAW_BYTES_CANONICALIZATION,
];

/** Notebook extension whose object the dathere-ag-jupyter/v1 rule fingerprints
 *  (spec §8.2, §8.7.2). */
const NOTEBOOK_EXTENSION_KEY = 'org.civicaitools.notebook';

/**
 * A package holds a surrogate code point without its pair, in a string or a member
 * name (specification §8.2). Such a string has no UTF-8 form, so the package's
 * canonical bytes, and its envelope hash, are not defined.
 */
export class UnpairedSurrogateError extends Error {
  /** The JSON Pointer (RFC 6901) of the string, or of the object whose member name it is: `""` for the top-level value. */
  readonly pointer: string;

  constructor(pointer: string) {
    super(`the value holds a surrogate code point without its pair at JSON Pointer ${JSON.stringify(pointer)}, so it has no UTF-8 form`);
    this.name = 'UnpairedSurrogateError';
    this.pointer = pointer;
  }
}

// Under the `u` flag a paired surrogate is one code point, so only an unpaired one matches.
const UNPAIRED_SURROGATE = /[\uD800-\uDFFF]/u;

/**
 * The JSON Pointer of the first string that holds an unpaired surrogate, or of the
 * object whose member name does; undefined when there is none. The walk keeps its own
 * stack, so a deeply nested value is read without recursion.
 */
export function findUnpairedSurrogate(value: unknown): string | undefined {
  interface Place {
    value: unknown;
    segment: string;
    parent: Place | null;
  }
  const pointerOf = (place: Place): string => {
    const segments: string[] = [];
    for (let p = place; p.parent; p = p.parent) segments.push(`/${p.segment.replace(/~/g, '~0').replace(/\//g, '~1')}`);
    return segments.reverse().join('');
  };
  const stack: Place[] = [{ value, segment: '', parent: null }];
  for (let place = stack.pop(); place; place = stack.pop()) {
    const v = place.value;
    if (typeof v === 'string') {
      if (UNPAIRED_SURROGATE.test(v)) return pointerOf(place);
    } else if (typeof v === 'object' && v !== null) {
      const members = Object.entries(v);
      if (!Array.isArray(v) && members.some(([name]) => UNPAIRED_SURROGATE.test(name))) return pointerOf(place);
      for (let i = members.length - 1; i >= 0; i--) {
        stack.push({ value: members[i][1], segment: members[i][0], parent: place });
      }
    }
  }
  return undefined;
}

/**
 * RFC 8785 JSON Canonicalization Scheme. Wraps the `canonicalize` reference
 * implementation (by the RFC 8785 author); its return type is
 * `string | undefined`, undefined when the input isn't JSON-canonicalizable
 * (e.g. `undefined`). We throw in that case so a malformed package fails loudly
 * rather than silently producing a wrong hash. A surrogate code point without its pair,
 * which the library refuses, is reported as `UnpairedSurrogateError`.
 */
export function jcs(value: unknown): string {
  let out: string | undefined;
  try {
    out = canonicalize(value);
  } catch (err) {
    const unpaired = findUnpairedSurrogate(value);
    throw unpaired === undefined ? err : new UnpairedSurrogateError(unpaired);
  }
  if (typeof out !== 'string') {
    throw new Error('JCS canonicalization produced no output (non-JSON value)');
  }
  return out;
}

/**
 * §8.2 detection rule: a package whose `contentHash` is embedded as a multihash
 * OBJECT (keyed by lowercase algorithm name, hex-string values) is a v0.1
 * package on the JCS chain. Absence — or an external single-SHA-256 hex string
 * carried out of band on the DB row — marks a pre-v0.1 package on the legacy
 * `JSON.stringify` chain.
 */
export function isMultihashContentHash(
  value: unknown,
): value is Record<string, string> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return false;
  }
  const entries = Object.entries(value as Record<string, unknown>);
  return entries.length > 0 && entries.every(([, v]) => typeof v === 'string');
}

/**
 * The envelope hash for a package, routed by the §8.2 detection rule:
 *   - v0.1 (multihash `contentHash` present) → SHA-256 of the RFC 8785 JCS
 *     canonicalization of the unsigned envelope.
 *   - pre-v0.1 (no multihash `contentHash`) → SHA-256 of the legacy
 *     insertion-order `JSON.stringify`, preserving byte-identical verification
 *     of every package published before the JCS switch.
 *
 * The signature envelope is persisted on the database row, not inside the
 * package object, so the package object already IS the unsigned envelope — there
 * is no `sig` field to strip here. Used by BOTH the packager and the verifier so
 * producer and verifier agree.
 *
 * Throws `UnpairedSurrogateError` on either chain for a package that holds a
 * surrogate code point without its pair: it has no canonical bytes to hash.
 */
export function computeEnvelopeHash(pkg: Record<string, unknown>): string {
  const unpaired = findUnpairedSurrogate(pkg);
  if (unpaired !== undefined) throw new UnpairedSurrogateError(unpaired);
  if (isMultihashContentHash(pkg['contentHash'])) {
    return sha256Hex(jcs(pkg));
  }
  return sha256Hex(JSON.stringify(pkg));
}

/**
 * SHA-256 of a package's off-log content, canonicalized per the named rule
 * (spec §8.2). Symmetric across produce/verify: `contentHash` is stripped before
 * hashing, so the result is identical whether the package already carries
 * `contentHash` (verify) or does not yet (packager).
 *
 *   - legacy-json/v1        → the canonical-JSON package with `contentHash`
 *     (and the sig envelope, which lives off-package here) omitted.
 *   - dathere-ag-jupyter/v1 → the executed notebook object
 *     (`extensions["org.civicaitools.notebook"]` and its rendered outputs).
 *   - raw-bytes/v1          → the UTF-8 bytes of an inline string `output`.
 *     An `output` that is not a string (a BlobRef, whose bytes live outside the
 *     package) throws here: those bytes have to be obtained first, which is what
 *     check #4's fetching path (`verifyContentHashWithFetch`) does.
 */
export function computeContentHashSha256(
  pkg: Record<string, unknown>,
  rule: string,
): string {
  if (rule === RAW_BYTES_CANONICALIZATION) {
    const output = pkg['output'];
    if (typeof output !== 'string') {
      throw new Error(
        'raw-bytes/v1 content hash over a package alone requires an inline string output',
      );
    }
    return sha256Hex(output);
  }
  if (rule === DATHERE_AG_JUPYTER_CANONICALIZATION) {
    const extensions = pkg['extensions'] as Record<string, unknown> | undefined;
    const notebook = extensions?.[NOTEBOOK_EXTENSION_KEY];
    if (notebook === undefined) {
      throw new Error(
        `dathere-ag-jupyter/v1 content hash requires the ${NOTEBOOK_EXTENSION_KEY} extension`,
      );
    }
    return sha256Hex(jcs(notebook));
  }
  // legacy-json/v1 (default): fingerprint the package minus contentHash.
  const rest: Record<string, unknown> = { ...pkg };
  delete rest['contentHash'];
  return sha256Hex(jcs(rest));
}
