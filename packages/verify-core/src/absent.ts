// The one rule for a member that says nothing: missing, null and the empty string are the
// same (spec §8.3.1 for an envelope's `kid`, §8.12.1 for a required payload field).
// Internal: index.ts does not export this file.

export function isAbsent(v: unknown): v is undefined | null | '' {
  return v === undefined || v === null || v === '';
}

/** A signature envelope's `kid`, or undefined when it has none. Any value that is not
 *  absent is the envelope's `kid`, a string or not; one that is no string is in no key
 *  document. */
export function envelopeKid(kid: unknown): string | undefined {
  return isAbsent(kid) ? undefined : (kid as string);
}
