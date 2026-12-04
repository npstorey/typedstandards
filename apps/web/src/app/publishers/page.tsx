import type { Metadata } from "next";
import { PHASE_PRODUCTION_BUILD } from "next/constants";
import { PublishersStatement, publishersMetadata } from "@/components/PublishersStatement";
import { SITE_LOOKUP_COUNT } from "@/lib/site-lookup-count";
import { lookupPublishers } from "@/lib/count-lookup";
import { publishersForPage } from "@/lib/publisher-index";

export const metadata: Metadata = publishersMetadata;

/** The index is read again at most hourly; the daily check also regenerates the page after each run. */
export const revalidate = 3600;

/** `/publishers` (typedstandards#188, phase T2 of TS-INDEX): the publisher index,
 *  kept where this build counts lookups (`SITE_LOOKUP_COUNT`). A failed read
 *  renders "unavailable" at build and keeps the last good copy at a regeneration
 *  (`publishersForPage`). */
export default async function PublishersPage() {
  const now = Date.now();
  const publishers = SITE_LOOKUP_COUNT
    ? publishersForPage(await lookupPublishers(now), process.env.NEXT_PHASE === PHASE_PRODUCTION_BUILD)
    : null;
  return <PublishersStatement lookupCount={SITE_LOOKUP_COUNT} publishers={publishers} />;
}
