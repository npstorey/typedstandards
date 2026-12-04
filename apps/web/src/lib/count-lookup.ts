import { after } from "next/server";
import { headers } from "next/headers";
import { LOOKUP_WRITE_TIMEOUT_MS, recordLookup, type LookupMonth, type LookupTotals } from "./lookup-count.ts";
import { SITE_LOOKUP_COUNT, siteLookupStore } from "./site-lookup-count.ts";
import { readPublishers, type Publishers, type StoredMonth } from "./publisher-index.ts";
import { sitePublisherStore } from "./site-publisher-index.ts";

/**
 * Count this request's lookup, after the response (typedstandards#143; IMPL
 * TS-143). The two verify pages call it with the input and host they hand the
 * Verifier, so the count reads the lookup as the verifier does. Nothing happens
 * unless this build counts; the write runs in Next's `after()`, so the reader
 * never waits on it, and `recordLookup` never throws.
 */
export async function countLookup(input: string, hintedHost: string | undefined): Promise<void> {
  if (!SITE_LOOKUP_COUNT) return;
  const requestHeaders = new Headers(await headers());
  after(async () => {
    await recordLookup({ input, hintedHost, headers: requestHeaders, store: await siteLookupStore() });
  });
}

/** The totals for `/privacy`, or `null` when nothing is counted yet or the read fails. */
export async function lookupTotals(): Promise<LookupTotals | null> {
  if (!SITE_LOOKUP_COUNT) return null;
  try {
    const store = await siteLookupStore();
    if (!store) return null;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const timeout = new Promise<null>((resolve) => {
      timer = setTimeout(() => resolve(null), LOOKUP_WRITE_TIMEOUT_MS);
    });
    try {
      return await Promise.race([store.totals(), timeout]);
    } finally {
      clearTimeout(timer);
    }
  } catch (err) {
    console.error(`lookup count: totals read failed (${err instanceof Error ? err.name : typeof err})`);
    return null;
  }
}

/** `read()`, or `null` when it fails or takes longer than `LOOKUP_WRITE_TIMEOUT_MS`; a failure is logged as a class only. */
async function timedRead<T>(what: string, read: () => Promise<T>): Promise<T | null> {
  if (!SITE_LOOKUP_COUNT) return null;
  try {
    let timer: ReturnType<typeof setTimeout> | undefined;
    const timeout = new Promise<null>((resolve) => {
      timer = setTimeout(() => resolve(null), LOOKUP_WRITE_TIMEOUT_MS);
    });
    try {
      return await Promise.race([read(), timeout]);
    } finally {
      clearTimeout(timer);
    }
  } catch (err) {
    console.error(`lookup count: ${what} read failed (${err instanceof Error ? err.name : typeof err})`);
    return null;
  }
}

/**
 * The publisher index for `/publishers` and its machine-readable file
 * (typedstandards#188, phase T2): the listed hosts with their counts at `now`, or
 * `null` when the read fails.
 */
export async function lookupPublishers(now: number): Promise<Publishers | null> {
  return timedRead("publishers", async () => {
    const store = await sitePublisherStore();
    if (!store) throw new Error("no store");
    return readPublishers(store, now);
  });
}

/**
 * The stored months for `/usage` (typedstandards#188, phase T2), and the first
 * counted day, or `null` when the read fails.
 */
export async function lookupStoredUsage(): Promise<{ stored: StoredMonth[]; firstDay: string | null } | null> {
  return timedRead("stored months", async () => {
    const store = await sitePublisherStore();
    if (!store) throw new Error("no store");
    const [stored, firstDay] = await Promise.all([store.storedMonths(), store.firstDay()]);
    return { stored, firstDay };
  });
}

/**
 * The totals by month for `/usage`, or `null` when the read fails or takes longer
 * than `LOOKUP_WRITE_TIMEOUT_MS`. A failure is logged as a class only.
 */
export async function lookupMonths(): Promise<LookupMonth[] | null> {
  if (!SITE_LOOKUP_COUNT) return null;
  try {
    const store = await siteLookupStore();
    if (!store) return null;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const timeout = new Promise<null>((resolve) => {
      timer = setTimeout(() => resolve(null), LOOKUP_WRITE_TIMEOUT_MS);
    });
    try {
      return await Promise.race([store.months(), timeout]);
    } finally {
      clearTimeout(timer);
    }
  } catch (err) {
    console.error(`lookup count: months read failed (${err instanceof Error ? err.name : typeof err})`);
    return null;
  }
}
