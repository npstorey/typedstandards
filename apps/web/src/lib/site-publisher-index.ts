import { publisherIndexStore, type PublisherIndexStore } from "./publisher-index.ts";

/** A parameterized query function over the count's database. */
export type SiteQuery = (text: string, params: unknown[]) => Promise<Record<string, unknown>[]>;

let query: Promise<SiteQuery | null> | undefined;

/**
 * The publisher index's connection (typedstandards#188, phase T2 of TS-INDEX):
 * the count's database at `LOOKUP_COUNT_DATABASE_URL`, read on the server at run
 * time through the driver's HTTP query, as `siteLookupStore()` reads it. `null`
 * when the address is not set where the code runs. The driver is loaded only here
 * and in `site-lookup-count.ts`.
 */
export function sitePublisherQuery(): Promise<SiteQuery | null> {
  query ??= (async () => {
    const url = process.env.LOOKUP_COUNT_DATABASE_URL;
    if (!url) return null;
    const { neon } = await import("@neondatabase/serverless");
    const sql = neon(url);
    return (text: string, params: unknown[]) => sql.query(text, params) as Promise<Record<string, unknown>[]>;
  })();
  return query;
}

/** The index's reads over that connection, or `null` without it. */
export async function sitePublisherStore(): Promise<PublisherIndexStore | null> {
  const q = await sitePublisherQuery();
  return q ? publisherIndexStore(q) : null;
}
