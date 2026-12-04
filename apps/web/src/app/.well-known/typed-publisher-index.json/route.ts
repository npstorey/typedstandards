import { SITE_LOOKUP_COUNT } from "@/lib/site-lookup-count";
import { lookupPublishers } from "@/lib/count-lookup";
import { indexFile } from "@/lib/publisher-index";

// The publisher index as a machine-readable file (typedstandards#188, phase T2 of
// TS-INDEX, W0-13), at `INDEX_FILE_PATH`: the same list `/publishers` shows, in its
// order, served in every build. Without the lookup count it carries an empty list.
//
// - CORS-open, and answering OPTIONS, as the host directory's file does. A route
//   that answers OPTIONS is rendered on request (Next's `hasNonStaticMethods`), as
//   the directory's is, so the file is cached by its `cache-control`, the
//   directory's: five minutes at the CDN, then served stale while it is read again.
// - A failed read answers 503 and is not cached.

const CORS_HEADERS = {
  "access-control-allow-origin": "*",
  "access-control-allow-methods": "GET, OPTIONS",
} as const;

export async function GET() {
  let body: Record<string, unknown>;
  if (SITE_LOOKUP_COUNT) {
    const publishers = await lookupPublishers(Date.now());
    if (publishers === null) {
      return new Response(null, { status: 503, headers: { "cache-control": "no-store", ...CORS_HEADERS } });
    }
    body = indexFile(publishers.state === "listed" ? publishers.publishers : []);
  } else {
    body = indexFile(null);
  }
  return new Response(JSON.stringify(body, null, 2) + "\n", {
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "public, max-age=300, s-maxage=300, stale-while-revalidate=86400",
      ...CORS_HEADERS,
    },
  });
}

export function OPTIONS() {
  return new Response(null, {
    headers: { ...CORS_HEADERS, "access-control-max-age": "86400" },
  });
}
