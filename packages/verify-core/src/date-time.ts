// RFC 3339 date-times, read as times. Internal: not part of the package's exports.

const RFC3339_DATE_TIME = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(?:Z|[+-]([01]\d|2[0-3]):[0-5]\d)$/i;

/** An RFC 3339 date-time with a time of day and an offset, in milliseconds. Null for
 *  anything else, and for a date or a time of day that does not exist. */
export function dateTimeMillis(value: unknown): number | null {
  const parts = typeof value === 'string' ? RFC3339_DATE_TIME.exec(value) : null;
  if (!parts) return null;
  const [year, month, day, hour, minute, second] = parts.slice(1, 7).map(Number) as [number, number, number, number, number, number];
  // A Date rolls 30 February over into March, so the parts are read back.
  const named = new Date(0);
  named.setUTCFullYear(year, month - 1, day);
  if (named.getUTCMonth() !== month - 1 || named.getUTCDate() !== day || hour > 23 || minute > 59 || second > 59) return null;
  return Date.parse((value as string).toUpperCase());
}
