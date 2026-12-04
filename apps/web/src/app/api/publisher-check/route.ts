import { revalidatePath } from "next/cache";
import declaredHosts from "../../../../declared-hosts.json";
import { SITE_LOOKUP_COUNT } from "@/lib/site-lookup-count";
import { sitePublisherQuery } from "@/lib/site-publisher-index";
import { checkEntry, fetchPublic, handleCheckRequest } from "@/lib/publisher-check";

// The publisher index's daily check (typedstandards#188, phase T2 of TS-INDEX),
// called once a day by the cron entry in `apps/web/vercel.json`. It acts only on
// `Authorization: Bearer <CRON_SECRET>`, compared in constant time; without
// `CRON_SECRET`, or in a build without the lookup count, it acts on no request.
// It reads the declared-hosts file as built, so the origins it checks are the
// merged file's.

export const dynamic = "force-dynamic";

export function GET(request: Request): Promise<Response> {
  return handleCheckRequest(request, {
    countOn: SITE_LOOKUP_COUNT,
    secret: process.env.CRON_SECRET,
    query: sitePublisherQuery,
    entries: declaredHosts,
    now: Date.now,
    check: (entry) => checkEntry(entry, (address) => fetchPublic(address)),
    revalidate: (path) => revalidatePath(path),
  });
}
